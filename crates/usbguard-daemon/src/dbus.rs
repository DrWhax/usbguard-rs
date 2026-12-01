//! Single-threaded async D-Bus + async Polkit control plane (`org.usbguardrs1`).
//!
//! Fixes C++ Findings 07, 08, and 19:
//! - Pure-Rust `zbus` on a `current_thread` Tokio runtime (no GLib, no separate bridge daemon).
//! - Asynchronous `org.freedesktop.PolicyKit1.Authority.CheckAuthorization` using the safe
//!   `system-bus-name` subject, bounded by a 30-second timeout and per-UID `AuthRateLimiter`.
//! - Never holds internal locks across `.await` points.
//! - Emits UTF-8-safe data only; signal reception restricted by `packaging/org.usbguardrs1.conf`.

#![cfg(feature = "desktop")]

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use usbguard_core::audit::PeerIdentity;
use usbguard_core::hash::DeviceHash;
use usbguard_core::policy::Action;
use usbguard_core::varlink::{encode_devices_json, encode_rules_json, encode_thunderbolt_devices_json};
use usbguard_sysfs::{SysFsBackend, ThunderboltBackend};
use usbguard_sysfs::policy_fs::{PolicyLoadOptions, load_policy_path};
use zbus::message::{Flags, Header};
use zbus::object_server::SignalEmitter;
use zbus::zvariant::Value;
use zbus::{Connection, Proxy, interface};

use crate::control::{AuthRateLimiter, AuthTicket};
use crate::overrides::MAX_OVERRIDE_REASON_BYTES;
use crate::reconciler::Reconciler;

const POLKIT_TIMEOUT: Duration = Duration::from_secs(30);
const DBUS_CRED_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_IN_FLIGHT_PER_UID: usize = 2;

/// RAII guard that releases an `AuthTicket` even if the enclosing D-Bus future is cancelled.
struct TicketGuard {
    limiter: Arc<Mutex<AuthRateLimiter>>,
    ticket: AuthTicket,
}

impl Drop for TicketGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.limiter.lock() {
            guard.release(self.ticket);
        }
    }
}

/// Reads the peer process's real primary GID from `/proc/<pid>/status` (`Gid:` line).
/// Falls back to `u32::MAX` (never forging root `gid: 0`) if the process exited.
fn read_proc_primary_gid(pid: u32) -> u32 {
    if pid == 0 {
        return u32::MAX;
    }
    let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) else {
        return u32::MAX;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Gid:") {
            if let Some(tok) = rest.split_whitespace().next()
                && let Ok(gid) = tok.parse::<u32>()
            {
                return gid;
            }
            break;
        }
    }
    u32::MAX
}

/// Device-controlled text for Polkit prompts: printable ASCII only, without
/// quotes, markup or `$` (Polkit substitutes `$(key)`), capped at `max` chars.
fn prompt_safe(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| (c.is_ascii_graphic() || *c == ' ') && !matches!(c, '"' | '<' | '>' | '&' | '$'))
        .take(max)
        .collect()
}

pub struct DbusManager<B: SysFsBackend + ThunderboltBackend + Send + 'static> {
    reconciler: Arc<Mutex<Reconciler<B>>>,
    limiter: Arc<Mutex<AuthRateLimiter>>,
    policy_path: PathBuf,
    load_opts: PolicyLoadOptions,
    connection: Connection,
}

impl<B: SysFsBackend + ThunderboltBackend + Send + 'static> DbusManager<B> {
    #[must_use]
    pub fn new(
        reconciler: Arc<Mutex<Reconciler<B>>>,
        policy_path: PathBuf,
        load_opts: PolicyLoadOptions,
        connection: Connection,
    ) -> Self {
        Self {
            reconciler,
            limiter: Arc::new(Mutex::new(AuthRateLimiter::new(
                MAX_IN_FLIGHT_PER_UID,
                POLKIT_TIMEOUT,
            ))),
            policy_path,
            load_opts,
            connection,
        }
    }

    /// Describes the attached device with `hash` for the Polkit prompt: VID:PID, a
    /// sanitized product name, the interface classes, and the port. The interfaces are
    /// what the admin most needs to see (e.g. a "flash drive" that also has `03:01:01`).
    fn describe_device_for_prompt(&self, hash: &DeviceHash) -> String {
        let Ok(guard) = self.reconciler.lock() else {
            return String::from("(device state unavailable)");
        };
        let Ok(devices) = guard.snapshot_devices() else {
            return String::from("(device list unavailable)");
        };
        let Some(dev) = devices.iter().find(|d| &d.hash == hash) else {
            return String::from("(device not attached)");
        };
        // The product string is device-controlled: keep printable ASCII only (no
        // control, bidi or zero-width characters, no quotes or markup) and cap its
        // length so it cannot impersonate prompt text.
        let name = prompt_safe(&dev.name, 48);
        let mut ifaces: Vec<String> = dev.interface_classes().iter().map(ToString::to_string).collect();
        ifaces.sort();
        ifaces.dedup();
        format!(
            "{} \"{}\" interfaces [{}] on port {}",
            dev.device_id,
            name,
            ifaces.join(", "),
            dev.port
        )
    }

    /// Polkit prompt text for a Thunderbolt device: IDs, sanitized names, the start
    /// of its UUID and the domain's security level.
    fn describe_thunderbolt_for_prompt(&self, hash: &DeviceHash) -> String {
        let Ok(guard) = self.reconciler.lock() else {
            return String::from("(device state unavailable)");
        };
        // Lightweight lookup: this runs before Polkit has authorized the caller.
        let Some((dev, domain, challenge_failed)) = guard.thunderbolt_prompt_info(hash) else {
            return String::from("(device not attached, or more than one device with this identity)");
        };
        let id = |v: Option<u16>| v.map_or_else(|| String::from("----"), |v| format!("{v:04x}"));
        format!(
            "Thunderbolt {}:{} \"{} {}\" (UUID {}...) on {} (security {}){}",
            id(dev.vendor),
            id(dev.device),
            prompt_safe(&dev.vendor_name, 32),
            prompt_safe(&dev.device_name, 32),
            dev.unique_id.get(..8).unwrap_or(""),
            domain.name,
            domain.security,
            if challenge_failed {
                " WARNING: this device FAILED its key check and may be a copy"
            } else {
                ""
            }
        )
    }

    async fn authorize_polkit(
        &self,
        header: &Header<'_>,
        action_id: &str,
        device: Option<&DeviceHash>,
        extra_details: &[(&str, String)],
    ) -> zbus::fdo::Result<PeerIdentity> {
        let sender = header
            .sender()
            .ok_or_else(|| zbus::fdo::Error::AuthFailed(String::from("missing D-Bus sender")))?
            .to_string();

        // Resolve peer UID & PID asynchronously from the D-Bus daemon with a bounded timeout.
        let (uid, pid) = tokio::time::timeout(DBUS_CRED_TIMEOUT, async {
            let dbus_proxy = Proxy::new(
                &self.connection,
                "org.freedesktop.DBus",
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
            )
            .await?;

            let uid: u32 = dbus_proxy
                .call("GetConnectionUnixUser", &(sender.as_str(),))
                .await?;
            let pid: u32 = dbus_proxy
                .call("GetConnectionUnixProcessID", &(sender.as_str(),))
                .await
                .unwrap_or(0);
            Ok::<(u32, u32), zbus::Error>((uid, pid))
        })
        .await
        .map_err(|_| zbus::fdo::Error::Timeout(String::from("D-Bus credential lookup timed out")))?
        .map_err(|e| zbus::fdo::Error::AuthFailed(e.to_string()))?;

        let gid = read_proc_primary_gid(pid);
        let peer = PeerIdentity { uid, gid, pid };

        // Acquire per-UID concurrency ticket (never held across `.await`; RAII releases on cancel).
        let ticket = {
            let mut guard = self
                .limiter
                .lock()
                .map_err(|_| zbus::fdo::Error::Failed(String::from("limiter lock poisoned")))?;
            guard.acquire(peer, Instant::now()).map_err(|_| {
                zbus::fdo::Error::LimitsExceeded(String::from(
                    "too many concurrent Polkit authorization requests for this user",
                ))
            })?
        };
        let _ticket_guard = TicketGuard {
            limiter: Arc::clone(&self.limiter),
            ticket,
        };

        // Built only after the per-UID ticket is held, so callers that are not yet
        // authorized cannot make the daemon scan sysfs at an unbounded rate.
        let mut prompt_details: Vec<(&str, String)> = extra_details.to_vec();
        if let Some(h) = device {
            let description = if action_id.contains("Thunderbolt") {
                self.describe_thunderbolt_for_prompt(h)
            } else {
                self.describe_device_for_prompt(h)
            };
            prompt_details.push(("device", description));
        }

        let allow_interactive = header.primary().flags().contains(Flags::AllowInteractiveAuth);
        let flags: u32 = u32::from(allow_interactive);

        let polkit_result = tokio::time::timeout(POLKIT_TIMEOUT, async {
            let proxy = Proxy::new(
                &self.connection,
                "org.freedesktop.PolicyKit1",
                "/org/freedesktop/PolicyKit1/Authority",
                "org.freedesktop.PolicyKit1.Authority",
            )
            .await?;

            let mut subject_details: HashMap<&str, Value<'_>> = HashMap::new();
            subject_details.insert("name", Value::from(sender.as_str()));
            let subject = ("system-bus-name", subject_details);
            // Substituted into the `.policy` message via `$(key)`.
            let details: HashMap<&str, &str> = prompt_details
                .iter()
                .map(|(k, v)| (*k, v.as_str()))
                .collect();

            let (is_authorized, _is_challenge, _out_details): (bool, bool, HashMap<String, String>) =
                proxy
                    .call(
                        "CheckAuthorization",
                        &(subject, action_id, details, flags, ""),
                    )
                    .await?;
            Ok::<bool, zbus::Error>(is_authorized)
        })
        .await;

        drop(_ticket_guard);

        match polkit_result {
            Ok(Ok(true)) => Ok(peer),
            Ok(Ok(false)) => Err(zbus::fdo::Error::AccessDenied(String::from(
                "not authorized by Polkit",
            ))),
            Ok(Err(e)) => Err(zbus::fdo::Error::AuthFailed(format!("Polkit error: {e}"))),
            Err(_) => Err(zbus::fdo::Error::Timeout(String::from(
                "Polkit authorization timed out",
            ))),
        }
    }
}

#[interface(name = "org.usbguardrs1.Manager")]
impl<B: SysFsBackend + ThunderboltBackend + Send + 'static> DbusManager<B> {
    async fn list_devices(&self, #[zbus(header)] header: Header<'_>) -> zbus::fdo::Result<Vec<String>> {
        let _peer = self
            .authorize_polkit(&header, "org.usbguardrs1.Manager.ListDevices", None, &[])
            .await?;
        let guard = self
            .reconciler
            .lock()
            .map_err(|_| zbus::fdo::Error::Failed(String::from("state lock poisoned")))?;
        let paths = guard
            .backend()
            .list_device_paths()
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
        let mut out = Vec::new();
        for p in paths {
            if let Ok(d) = guard.backend().read_device(&p) {
                out.push(format!(
                    "{} {} authorized={} hash={}",
                    d.port, d.device_id, d.authorized, d.hash
                ));
            }
        }
        Ok(out)
    }

    async fn list_rules(&self, #[zbus(header)] header: Header<'_>) -> zbus::fdo::Result<Vec<String>> {
        let _peer = self
            .authorize_polkit(&header, "org.usbguardrs1.Manager.ListRules", None, &[])
            .await?;
        let guard = self
            .reconciler
            .lock()
            .map_err(|_| zbus::fdo::Error::Failed(String::from("state lock poisoned")))?;
        Ok(guard
            .policy()
            .rules
            .iter()
            .map(|r| format!("{}: {:?}", r.id, r.action))
            .collect())
    }

    async fn list_devices_json(&self, #[zbus(header)] header: Header<'_>) -> zbus::fdo::Result<String> {
        let _peer = self
            .authorize_polkit(&header, "org.usbguardrs1.Manager.ListDevices", None, &[])
            .await?;
        let guard = self
            .reconciler
            .lock()
            .map_err(|_| zbus::fdo::Error::Failed(String::from("state lock poisoned")))?;
        let devices = guard
            .snapshot_devices()
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
        Ok(encode_devices_json(&devices))
    }

    async fn list_rules_json(&self, #[zbus(header)] header: Header<'_>) -> zbus::fdo::Result<String> {
        let _peer = self
            .authorize_polkit(&header, "org.usbguardrs1.Manager.ListRules", None, &[])
            .await?;
        let guard = self
            .reconciler
            .lock()
            .map_err(|_| zbus::fdo::Error::Failed(String::from("state lock poisoned")))?;
        Ok(encode_rules_json(&guard.policy().rules))
    }

    async fn allow_device_permanently(
        &self,
        #[zbus(header)] header: Header<'_>,
        hash: String,
        include_port: bool,
    ) -> zbus::fdo::Result<String> {
        let parsed_hash = DeviceHash::parse(&hash)
            .map_err(|e| zbus::fdo::Error::InvalidArgs(e.to_string()))?;
        let peer = self
            .authorize_polkit(
                &header,
                "org.usbguardrs1.Manager.AllowDevicePermanently",
                Some(&parsed_hash),
                &[],
            )
            .await?;
        let mut guard = self
            .reconciler
            .lock()
            .map_err(|_| zbus::fdo::Error::Failed(String::from("state lock poisoned")))?;
        guard
            .allow_device_permanently(
                peer,
                parsed_hash,
                include_port,
                &self.policy_path,
                self.load_opts,
                Instant::now(),
            )
            .map_err(zbus::fdo::Error::Failed)
    }

    /// Broadcast signal emitted on USB device state changes (restricted to `root` / `wheel`
    /// by `packaging/org.usbguardrs1.conf`).
    #[zbus(signal)]
    pub async fn device_changed(
        emitter: &SignalEmitter<'_>,
        sysfs_path: &str,
    ) -> zbus::Result<()>;

    async fn set_temporary_override(
        &self,
        #[zbus(header)] header: Header<'_>,
        hash: String,
        action: String,
        ttl_secs: u64,
        reason: String,
    ) -> zbus::fdo::Result<()> {
        if ttl_secs == 0 || ttl_secs > 86_400 {
            return Err(zbus::fdo::Error::InvalidArgs(String::from(
                "ttl_secs must be between 1 and 86400",
            )));
        }
        if reason.len() > MAX_OVERRIDE_REASON_BYTES {
            return Err(zbus::fdo::Error::InvalidArgs(String::from(
                "reason must be at most 256 bytes",
            )));
        }
        let parsed_hash = DeviceHash::parse(&hash)
            .map_err(|e| zbus::fdo::Error::InvalidArgs(e.to_string()))?;
        let parsed_action = match action.as_str() {
            "allow" => Action::Allow,
            "block" => Action::Block,
            "reject" => Action::Reject,
            _ => {
                return Err(zbus::fdo::Error::InvalidArgs(String::from(
                    "action must be allow, block, or reject",
                )));
            }
        };
        let peer = self
            .authorize_polkit(
                &header,
                "org.usbguardrs1.Manager.SetTemporaryOverride",
                Some(&parsed_hash),
                &[
                    ("override_action", action.clone()),
                    ("ttl_secs", ttl_secs.to_string()),
                ],
            )
            .await?;
        let mut guard = self
            .reconciler
            .lock()
            .map_err(|_| zbus::fdo::Error::Failed(String::from("state lock poisoned")))?;
        guard
            .set_temporary_override(
                peer,
                parsed_hash,
                parsed_action,
                Duration::from_secs(ttl_secs),
                reason,
                Instant::now(),
            )
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))
    }

    async fn list_thunderbolt_devices_json(&self, #[zbus(header)] header: Header<'_>) -> zbus::fdo::Result<String> {
        let _peer = self
            .authorize_polkit(&header, "org.usbguardrs1.Manager.ListDevices", None, &[])
            .await?;
        let guard = self
            .reconciler
            .lock()
            .map_err(|_| zbus::fdo::Error::Failed(String::from("state lock poisoned")))?;
        let devices = guard
            .list_thunderbolt_devices(Instant::now())
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
        Ok(encode_thunderbolt_devices_json(&devices))
    }

    async fn set_thunderbolt_override(
        &self,
        #[zbus(header)] header: Header<'_>,
        hash: String,
        action: String,
        ttl_secs: u64,
        reason: String,
    ) -> zbus::fdo::Result<()> {
        if ttl_secs == 0 || ttl_secs > 86_400 {
            return Err(zbus::fdo::Error::InvalidArgs(String::from(
                "ttl_secs must be between 1 and 86400",
            )));
        }
        if reason.len() > MAX_OVERRIDE_REASON_BYTES {
            return Err(zbus::fdo::Error::InvalidArgs(String::from(
                "reason must be at most 256 bytes",
            )));
        }
        let parsed_hash = DeviceHash::parse(&hash)
            .map_err(|e| zbus::fdo::Error::InvalidArgs(e.to_string()))?;
        let parsed_action = match action.as_str() {
            "allow" => Action::Allow,
            "block" => Action::Block,
            _ => {
                return Err(zbus::fdo::Error::InvalidArgs(String::from(
                    "action must be allow or block",
                )));
            }
        };
        let peer = self
            .authorize_polkit(
                &header,
                "org.usbguardrs1.Manager.SetThunderboltOverride",
                Some(&parsed_hash),
                &[
                    ("override_action", action.clone()),
                    ("ttl_secs", ttl_secs.to_string()),
                ],
            )
            .await?;
        let mut guard = self
            .reconciler
            .lock()
            .map_err(|_| zbus::fdo::Error::Failed(String::from("state lock poisoned")))?;
        guard
            .set_thunderbolt_override(
                peer,
                parsed_hash,
                parsed_action,
                Duration::from_secs(ttl_secs),
                reason,
                Instant::now(),
            )
            .map_err(zbus::fdo::Error::Failed)
    }

    async fn allow_thunderbolt_permanently(
        &self,
        #[zbus(header)] header: Header<'_>,
        hash: String,
    ) -> zbus::fdo::Result<String> {
        let parsed_hash = DeviceHash::parse(&hash)
            .map_err(|e| zbus::fdo::Error::InvalidArgs(e.to_string()))?;
        let peer = self
            .authorize_polkit(
                &header,
                "org.usbguardrs1.Manager.AllowThunderboltPermanently",
                Some(&parsed_hash),
                &[],
            )
            .await?;
        let mut guard = self
            .reconciler
            .lock()
            .map_err(|_| zbus::fdo::Error::Failed(String::from("state lock poisoned")))?;
        guard
            .allow_thunderbolt_permanently(
                peer,
                parsed_hash,
                &self.policy_path,
                self.load_opts,
                Instant::now(),
            )
            .map_err(zbus::fdo::Error::Failed)
    }

    async fn reload_policy(&self, #[zbus(header)] header: Header<'_>) -> zbus::fdo::Result<u32> {
        let peer = self
            .authorize_polkit(&header, "org.usbguardrs1.Manager.ReloadPolicy", None, &[])
            .await?;
        let new_policy = load_policy_path(&self.policy_path, self.load_opts)
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
        let count = u32::try_from(new_policy.rules.len()).unwrap_or(u32::MAX);
        let mut guard = self
            .reconciler
            .lock()
            .map_err(|_| zbus::fdo::Error::Failed(String::from("state lock poisoned")))?;
        guard
            .reload_policy(new_policy, peer, Instant::now())
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
        Ok(count)
    }
}
