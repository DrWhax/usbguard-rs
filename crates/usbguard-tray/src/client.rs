//! Background daemon client supporting both D-Bus (`org.usbguardrs1` + Polkit)
//! and Varlink Unix sockets (`org.usbguardrs.Manager`).

use std::collections::HashSet;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::Duration;

use serde::Deserialize;
use usbguard_core::policy::Action;
use usbguard_core::varlink::{MAX_VARLINK_MESSAGE_BYTES, VarlinkMethod, encode_request};
use zbus::Connection;
use zbus::proxy::{Builder, MethodFlags};

#[derive(Debug, Clone)]
pub enum DaemonTransport {
    DbusSystem,
    DbusSession,
    Varlink(PathBuf),
}

impl DaemonTransport {
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::DbusSystem => String::from("D-Bus (system)"),
            Self::DbusSession => String::from("D-Bus (session)"),
            Self::Varlink(p) => format!("Varlink ({})", p.display()),
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct DeviceInfo {
    pub sysfs_path: String,
    #[serde(default)]
    pub port: String,
    pub device_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub serial: String,
    pub hash: String,
    pub authorized: bool,
    #[serde(default)]
    pub is_controller: bool,
    #[serde(default)]
    pub interfaces: Vec<String>,
}

/// Device-reported text for display: printable ASCII only (no control, bidi or
/// zero-width characters), capped, so a device cannot fake UI text or layout.
#[must_use]
pub fn display_safe(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(max)
        .collect()
}

impl DeviceInfo {
    #[must_use]
    pub fn display_name(&self) -> String {
        let name = display_safe(&self.name, 64);
        if name.trim().is_empty() {
            format!("USB Device {}", display_safe(&self.device_id, 16))
        } else {
            name
        }
    }

    #[must_use]
    pub fn short_hash(&self) -> String {
        match self.hash.get(..19) {
            Some(prefix) => format!("{prefix}..."),
            None => self.hash.clone(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct RuleInfo {
    pub id: String,
    pub action: String,
    #[serde(default)]
    pub device_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub interfaces: String,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct TbDecisionInfo {
    pub action: String,
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub source: String,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct TbOverrideInfo {
    pub action: String,
    pub expires_in_secs: u64,
}

/// A Thunderbolt/USB4 device as `ListThunderboltDevices` reports it.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct ThunderboltInfo {
    pub sysfs_path: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub security: String,
    pub enforced: bool,
    #[serde(default)]
    pub not_enforced_reason: Option<String>,
    pub hash: String,
    #[serde(default)]
    pub unique_id: String,
    #[serde(default)]
    pub device_id: String,
    #[serde(default)]
    pub vendor_name: String,
    #[serde(default)]
    pub device_name: String,
    #[serde(default)]
    pub generation: Option<u8>,
    /// 0, 1 or 2 (2 = authorized after a key challenge).
    pub authorized: u8,
    #[serde(default)]
    pub key_supported: bool,
    #[serde(default)]
    pub key_stored: Option<bool>,
    #[serde(default)]
    pub revocable: bool,
    #[serde(default)]
    pub decision: Option<TbDecisionInfo>,
    #[serde(default, rename = "override")]
    pub override_info: Option<TbOverrideInfo>,
    #[serde(default)]
    pub challenge_failed: bool,
}

impl ThunderboltInfo {
    #[must_use]
    pub fn display_name(&self) -> String {
        let name = format!(
            "{} {}",
            display_safe(&self.vendor_name, 32).trim(),
            display_safe(&self.device_name, 32).trim()
        );
        if name.trim().is_empty() {
            format!("Thunderbolt device {}", display_safe(&self.device_id, 16))
        } else {
            name.trim().to_owned()
        }
    }

    #[must_use]
    pub fn is_authorized(&self) -> bool {
        self.authorized != 0
    }

    /// Blocked by usbguard-rs (on an enforced domain, without PCIe tunnels).
    #[must_use]
    pub fn is_blocked(&self) -> bool {
        self.enforced && !self.is_authorized()
    }

    #[must_use]
    pub fn is_secure(&self) -> bool {
        self.security == "secure"
    }

    #[must_use]
    pub fn short_uuid(&self) -> &str {
        self.unique_id.get(..8).unwrap_or(&self.unique_id)
    }
}

#[derive(Debug, Deserialize)]
struct ThunderboltEnvelope {
    devices: Vec<ThunderboltInfo>,
}

#[derive(Debug, Deserialize)]
struct DevicesEnvelope {
    devices: Vec<DeviceInfo>,
}

#[derive(Debug, Deserialize)]
struct RulesEnvelope {
    rules: Vec<RuleInfo>,
}

#[derive(Debug, Deserialize)]
struct VarlinkResponse<T> {
    parameters: Option<T>,
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RuleIdParams {
    rule_id: String,
}

#[derive(Debug, Deserialize)]
struct RuleCountParams {
    rule_count: usize,
}

#[derive(Debug, Clone)]
pub enum DaemonCommand {
    Refresh,
    SetTemporaryOverride {
        hash: String,
        action: Action,
        ttl_secs: u64,
        reason: String,
    },
    AllowDevicePermanently {
        hash: String,
        include_port: bool,
    },
    ReloadPolicy,
    /// `action` is `Allow` or `Block`.
    SetThunderboltOverride {
        hash: String,
        action: Action,
        ttl_secs: u64,
        reason: String,
    },
    /// Adds an allow rule and, on `secure` domains, enrolls a key.
    AllowThunderboltPermanently {
        hash: String,
    },
}

#[derive(Debug, Clone)]
pub enum DaemonEvent {
    Snapshot {
        devices: Vec<DeviceInfo>,
        rules: Option<Vec<RuleInfo>>,
        /// Empty when the daemon has no Thunderbolt support or listing failed.
        thunderbolt: Vec<ThunderboltInfo>,
    },
    ActionOk(String),
    Error(String),
}

/// Spawns the background daemon worker thread and returns `(command_tx, event_rx)`.
#[must_use]
pub fn spawn_daemon_worker(
    transport: DaemonTransport,
    wake_ui: Box<dyn Fn() + Send + Sync>,
) -> (Sender<DaemonCommand>, Receiver<DaemonEvent>) {
    let (cmd_tx, cmd_rx) = mpsc::channel::<DaemonCommand>();
    let (ev_tx, ev_rx) = mpsc::channel::<DaemonEvent>();

    thread::spawn(move || {
        match transport {
            DaemonTransport::Varlink(path) => {
                run_varlink_worker(&path, &cmd_rx, &ev_tx, wake_ui.as_ref());
            }
            DaemonTransport::DbusSystem => {
                run_dbus_worker(false, cmd_rx, ev_tx, wake_ui);
            }
            DaemonTransport::DbusSession => {
                run_dbus_worker(true, cmd_rx, ev_tx, wake_ui);
            }
        }
    });

    (cmd_tx, ev_rx)
}

fn run_varlink_worker(
    socket_path: &Path,
    cmd_rx: &Receiver<DaemonCommand>,
    ev_tx: &Sender<DaemonEvent>,
    wake_ui: &(dyn Fn() + Send + Sync),
) {
    // Initial refresh immediately on startup
    emit_varlink_refresh(socket_path, ev_tx, wake_ui);

    loop {
        match cmd_rx.recv_timeout(Duration::from_secs(3)) {
            Ok(DaemonCommand::Refresh) | Err(mpsc::RecvTimeoutError::Timeout) => {
                emit_varlink_refresh(socket_path, ev_tx, wake_ui);
            }
            Ok(DaemonCommand::SetTemporaryOverride {
                hash,
                action,
                ttl_secs,
                reason,
            }) => {
                let method = VarlinkMethod::SetTemporaryOverride {
                    hash,
                    action,
                    ttl_secs,
                    reason,
                };
                match varlink_call(socket_path, &method) {
                    Ok(_) => {
                        let _ = ev_tx.send(DaemonEvent::ActionOk(format!(
                            "Applied temporary {:?} override ({ttl_secs}s)",
                            action
                        )));
                        emit_varlink_refresh(socket_path, ev_tx, wake_ui);
                    }
                    Err(e) => {
                        let _ = ev_tx.send(DaemonEvent::Error(e));
                        wake_ui();
                    }
                }
            }
            Ok(DaemonCommand::AllowDevicePermanently { hash, include_port }) => {
                let method = VarlinkMethod::AllowDevicePermanently { hash, include_port };
                match varlink_call(socket_path, &method) {
                    Ok(raw) => {
                        let msg = serde_json::from_str::<VarlinkResponse<RuleIdParams>>(&raw)
                            .ok()
                            .and_then(|r| r.parameters)
                            .map_or_else(
                                || String::from("Added permanent allow rule"),
                                |p| format!("Added permanent rule '{}'", p.rule_id),
                            );
                        let _ = ev_tx.send(DaemonEvent::ActionOk(msg));
                        emit_varlink_refresh(socket_path, ev_tx, wake_ui);
                    }
                    Err(e) => {
                        let _ = ev_tx.send(DaemonEvent::Error(e));
                        wake_ui();
                    }
                }
            }
            Ok(DaemonCommand::SetThunderboltOverride {
                hash,
                action,
                ttl_secs,
                reason,
            }) => {
                let method = VarlinkMethod::SetThunderboltOverride {
                    hash,
                    action,
                    ttl_secs,
                    reason,
                };
                match varlink_call(socket_path, &method) {
                    Ok(_) => {
                        let _ = ev_tx.send(DaemonEvent::ActionOk(format!(
                            "Applied temporary Thunderbolt {action:?} override ({ttl_secs}s)"
                        )));
                        emit_varlink_refresh(socket_path, ev_tx, wake_ui);
                    }
                    Err(e) => {
                        let _ = ev_tx.send(DaemonEvent::Error(e));
                        wake_ui();
                    }
                }
            }
            Ok(DaemonCommand::AllowThunderboltPermanently { hash }) => {
                let method = VarlinkMethod::AllowThunderboltPermanently { hash };
                match varlink_call(socket_path, &method) {
                    Ok(raw) => {
                        let msg = serde_json::from_str::<VarlinkResponse<RuleIdParams>>(&raw)
                            .ok()
                            .and_then(|r| r.parameters)
                            .map_or_else(
                                || String::from("Thunderbolt device allowed permanently"),
                                |p| format!("Thunderbolt device allowed by rule '{}'", p.rule_id),
                            );
                        let _ = ev_tx.send(DaemonEvent::ActionOk(msg));
                        emit_varlink_refresh(socket_path, ev_tx, wake_ui);
                    }
                    Err(e) => {
                        let _ = ev_tx.send(DaemonEvent::Error(e));
                        wake_ui();
                    }
                }
            }
            Ok(DaemonCommand::ReloadPolicy) => match varlink_call(socket_path, &VarlinkMethod::ReloadPolicy) {
                Ok(raw) => {
                    let msg = serde_json::from_str::<VarlinkResponse<RuleCountParams>>(&raw)
                        .ok()
                        .and_then(|r| r.parameters)
                        .map_or_else(
                            || String::from("Reloaded policy"),
                            |p| format!("Reloaded policy ({} rule(s))", p.rule_count),
                        );
                    let _ = ev_tx.send(DaemonEvent::ActionOk(msg));
                    emit_varlink_refresh(socket_path, ev_tx, wake_ui);
                }
                Err(e) => {
                    let _ = ev_tx.send(DaemonEvent::Error(e));
                    wake_ui();
                }
            },
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
}

fn emit_varlink_refresh(
    socket_path: &Path,
    ev_tx: &Sender<DaemonEvent>,
    wake_ui: &(dyn Fn() + Send + Sync),
) {
    let devices_res = varlink_call(socket_path, &VarlinkMethod::ListDevices).and_then(|raw| {
        let resp: VarlinkResponse<DevicesEnvelope> =
            serde_json::from_str(&raw).map_err(|e| format!("invalid devices JSON: {e}"))?;
        if let Some(err) = resp.error {
            return Err(err);
        }
        Ok(resp.parameters.map(|p| p.devices).unwrap_or_default())
    });

    let rules = varlink_call(socket_path, &VarlinkMethod::ListRules)
        .ok()
        .and_then(|raw| serde_json::from_str::<VarlinkResponse<RulesEnvelope>>(&raw).ok())
        .and_then(|r| r.parameters.map(|p| p.rules));

    let thunderbolt = varlink_call(socket_path, &VarlinkMethod::ListThunderboltDevices)
        .ok()
        .and_then(|raw| serde_json::from_str::<VarlinkResponse<ThunderboltEnvelope>>(&raw).ok())
        .and_then(|r| r.parameters.map(|p| p.devices))
        .unwrap_or_default();

    match devices_res {
        Ok(devices) => {
            let _ = ev_tx.send(DaemonEvent::Snapshot {
                devices,
                rules,
                thunderbolt,
            });
        }
        Err(e) => {
            let _ = ev_tx.send(DaemonEvent::Error(e));
        }
    }
    wake_ui();
}

fn varlink_call(socket_path: &Path, method: &VarlinkMethod) -> Result<String, String> {
    let mut stream = UnixStream::connect(socket_path)
        .map_err(|e| format!("cannot connect to {}: {e}", socket_path.display()))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let encoded = encode_request(method);
    stream
        .write_all(&encoded)
        .map_err(|e| format!("varlink write failed: {e}"))?;

    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match stream.read(&mut byte) {
            Ok(0) => break,
            Ok(_) if byte[0] == 0 => break,
            Ok(_) => {
                if buf.len() >= MAX_VARLINK_MESSAGE_BYTES {
                    return Err(String::from("varlink response exceeded 64 KiB limit"));
                }
                buf.push(byte[0]);
            }
            Err(e) => return Err(format!("varlink read failed: {e}")),
        }
    }

    let text = String::from_utf8(buf).map_err(|_| String::from("invalid UTF-8 response"))?;
    if let Ok(err_env) = serde_json::from_str::<serde_json::Value>(&text)
        && let Some(err_name) = err_env.get("error").and_then(serde_json::Value::as_str)
    {
        let msg = err_env
            .get("parameters")
            .and_then(|p| p.get("message"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or(err_name);
        return Err(format!("{err_name}: {msg}"));
    }
    Ok(text)
}

fn run_dbus_worker(
    session_bus: bool,
    cmd_rx: Receiver<DaemonCommand>,
    ev_tx: Sender<DaemonEvent>,
    wake_ui: Box<dyn Fn() + Send + Sync>,
) {
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        let _ = ev_tx.send(DaemonEvent::Error(String::from(
            "failed to start async runtime",
        )));
        wake_ui();
        return;
    };

    rt.block_on(async move {
        let conn_res = if session_bus {
            Connection::session().await
        } else {
            Connection::system().await
        };
        let conn = match conn_res {
            Ok(c) => c,
            Err(e) => {
                let _ = ev_tx.send(DaemonEvent::Error(format!("D-Bus connection failed: {e}")));
                wake_ui();
                return;
            }
        };

        // Optional session bus connection for Freedesktop desktop notifications on new blocked devices.
        let notify_conn = Connection::session().await.ok();
        let mut seen_blocked: HashSet<String> = HashSet::new();

        // Initial refresh
        emit_dbus_refresh(
            &conn,
            notify_conn.as_ref(),
            &mut seen_blocked,
            false,
            &ev_tx,
            wake_ui.as_ref(),
        )
        .await;

        let mut tick = tokio::time::interval(Duration::from_secs(2));
        loop {
            while let Ok(cmd) = cmd_rx.try_recv() {
                handle_dbus_cmd(
                    &conn,
                    notify_conn.as_ref(),
                    &mut seen_blocked,
                    cmd,
                    &ev_tx,
                    wake_ui.as_ref(),
                )
                .await;
            }

            tick.tick().await;
            while let Ok(cmd) = cmd_rx.try_recv() {
                handle_dbus_cmd(
                    &conn,
                    notify_conn.as_ref(),
                    &mut seen_blocked,
                    cmd,
                    &ev_tx,
                    wake_ui.as_ref(),
                )
                .await;
            }
            emit_dbus_refresh(
                &conn,
                notify_conn.as_ref(),
                &mut seen_blocked,
                false,
                &ev_tx,
                wake_ui.as_ref(),
            )
            .await;
        }
    });
}

async fn handle_dbus_cmd(
    conn: &Connection,
    notify_conn: Option<&Connection>,
    seen_blocked: &mut HashSet<String>,
    cmd: DaemonCommand,
    ev_tx: &Sender<DaemonEvent>,
    wake_ui: &(dyn Fn() + Send + Sync),
) {
    match cmd {
        DaemonCommand::Refresh => {
            emit_dbus_refresh(conn, notify_conn, seen_blocked, true, ev_tx, wake_ui).await;
        }
        DaemonCommand::SetTemporaryOverride {
            hash,
            action,
            ttl_secs,
            reason,
        } => {
            let act_str = match action {
                Action::Allow => "allow",
                Action::Block => "block",
                Action::Reject => "reject",
            };
            let res: Result<(), String> = dbus_call_interactive(
                conn,
                "SetTemporaryOverride",
                &(hash.as_str(), act_str, ttl_secs, reason.as_str()),
            )
            .await;
            match res {
                Ok(()) => {
                    let _ = ev_tx.send(DaemonEvent::ActionOk(format!(
                        "Applied temporary {act_str} override ({ttl_secs}s)"
                    )));
                    emit_dbus_refresh(conn, notify_conn, seen_blocked, false, ev_tx, wake_ui).await;
                }
                Err(e) => {
                    let _ = ev_tx.send(DaemonEvent::Error(e));
                    wake_ui();
                }
            }
        }
        DaemonCommand::AllowDevicePermanently { hash, include_port } => {
            let res: Result<String, String> = dbus_call_interactive(
                conn,
                "AllowDevicePermanently",
                &(hash.as_str(), include_port),
            )
            .await;
            match res {
                Ok(rule_id) => {
                    let _ = ev_tx.send(DaemonEvent::ActionOk(format!(
                        "Added permanent rule '{rule_id}'"
                    )));
                    emit_dbus_refresh(conn, notify_conn, seen_blocked, true, ev_tx, wake_ui).await;
                }
                Err(e) => {
                    let _ = ev_tx.send(DaemonEvent::Error(e));
                    wake_ui();
                }
            }
        }
        DaemonCommand::SetThunderboltOverride {
            hash,
            action,
            ttl_secs,
            reason,
        } => {
            let act_str = if action == Action::Allow { "allow" } else { "block" };
            let res: Result<(), String> = dbus_call_interactive(
                conn,
                "SetThunderboltOverride",
                &(hash.as_str(), act_str, ttl_secs, reason.as_str()),
            )
            .await;
            match res {
                Ok(()) => {
                    let _ = ev_tx.send(DaemonEvent::ActionOk(format!(
                        "Applied temporary Thunderbolt {act_str} override ({ttl_secs}s)"
                    )));
                    emit_dbus_refresh(conn, notify_conn, seen_blocked, false, ev_tx, wake_ui).await;
                }
                Err(e) => {
                    let _ = ev_tx.send(DaemonEvent::Error(e));
                    wake_ui();
                }
            }
        }
        DaemonCommand::AllowThunderboltPermanently { hash } => {
            let res: Result<String, String> =
                dbus_call_interactive(conn, "AllowThunderboltPermanently", &(hash.as_str(),)).await;
            match res {
                Ok(rule_id) => {
                    let _ = ev_tx.send(DaemonEvent::ActionOk(format!(
                        "Thunderbolt device allowed by rule '{rule_id}'"
                    )));
                    emit_dbus_refresh(conn, notify_conn, seen_blocked, true, ev_tx, wake_ui).await;
                }
                Err(e) => {
                    let _ = ev_tx.send(DaemonEvent::Error(e));
                    wake_ui();
                }
            }
        }
        DaemonCommand::ReloadPolicy => {
            let res: Result<u32, String> =
                dbus_call_interactive(conn, "ReloadPolicy", &()).await;
            match res {
                Ok(count) => {
                    let _ = ev_tx.send(DaemonEvent::ActionOk(format!(
                        "Reloaded policy ({count} rule(s))"
                    )));
                    emit_dbus_refresh(conn, notify_conn, seen_blocked, true, ev_tx, wake_ui).await;
                }
                Err(e) => {
                    let _ = ev_tx.send(DaemonEvent::Error(e));
                    wake_ui();
                }
            }
        }
    }
}

async fn emit_dbus_refresh(
    conn: &Connection,
    notify_conn: Option<&Connection>,
    seen_blocked: &mut HashSet<String>,
    include_rules: bool,
    ev_tx: &Sender<DaemonEvent>,
    wake_ui: &(dyn Fn() + Send + Sync),
) {
    let proxy = match Builder::<zbus::Proxy<'_>>::new(conn)
        .destination("org.usbguardrs1")
        .and_then(|b| b.path("/org/usbguardrs1/Manager"))
        .and_then(|b| b.interface("org.usbguardrs1.Manager"))
    {
        Ok(b) => match b.build().await {
            Ok(p) => p,
            Err(e) => {
                let _ = ev_tx.send(DaemonEvent::Error(format!("D-Bus proxy failed: {e}")));
                wake_ui();
                return;
            }
        },
        Err(e) => {
            let _ = ev_tx.send(DaemonEvent::Error(format!("D-Bus setup error: {e}")));
            wake_ui();
            return;
        }
    };

    let devices_json: Result<String, zbus::Error> = proxy.call("ListDevicesJson", &()).await;
    let devices = match devices_json {
        Ok(raw) => match serde_json::from_str::<DevicesEnvelope>(&raw) {
            Ok(env) => env.devices,
            Err(e) => {
                let _ = ev_tx.send(DaemonEvent::Error(format!("invalid devices JSON: {e}")));
                wake_ui();
                return;
            }
        },
        Err(e) => {
            let _ = ev_tx.send(DaemonEvent::Error(format!("ListDevicesJson failed: {e}")));
            wake_ui();
            return;
        }
    };

    // Older daemons (or a denied listing) simply show no Thunderbolt section.
    let thunderbolt: Vec<ThunderboltInfo> = proxy
        .call::<_, _, String>("ListThunderboltDevicesJson", &())
        .await
        .ok()
        .and_then(|raw| serde_json::from_str::<ThunderboltEnvelope>(&raw).ok())
        .map(|e| e.devices)
        .unwrap_or_default();

    // Emit a desktop notification for any newly blocked USB or Thunderbolt device.
    let mut current_blocked: HashSet<String> = devices
        .iter()
        .filter(|d| !d.is_controller && !d.authorized)
        .map(|d| d.hash.clone())
        .collect();
    current_blocked.extend(thunderbolt.iter().filter(|t| t.is_blocked()).map(|t| t.hash.clone()));
    if let Some(sconn) = notify_conn {
        for dev in devices.iter().filter(|d| !d.is_controller && !d.authorized) {
            if !seen_blocked.contains(&dev.hash) {
                notify_blocked_device(sconn, dev).await;
            }
        }
        for tb in thunderbolt.iter().filter(|t| t.is_blocked()) {
            if !seen_blocked.contains(&tb.hash) {
                notify(
                    sconn,
                    &format!("Thunderbolt device blocked: {}", tb.display_name()),
                    &format!(
                        "ID {} ({}…). It has no PCIe access. Open usbguard-rs in the menubar to allow it.",
                        tb.device_id,
                        tb.short_uuid()
                    ),
                )
                .await;
            }
        }
    }
    *seen_blocked = current_blocked;

    // Only fetch rules without prompting Polkit on background ticks; on explicit refresh allow interactive auth if needed.
    let rules = if include_rules {
        proxy
            .call::<_, _, String>("ListRulesJson", &())
            .await
            .ok()
            .and_then(|raw| serde_json::from_str::<RulesEnvelope>(&raw).ok())
            .map(|e| e.rules)
    } else {
        None
    };

    let _ = ev_tx.send(DaemonEvent::Snapshot {
        devices,
        rules,
        thunderbolt,
    });
    wake_ui();
}

async fn notify_blocked_device(session_conn: &Connection, dev: &DeviceInfo) {
    let summary = format!("USB device blocked: {}", dev.display_name());
    let body = format!(
        "ID {} on port {}. Open usbguard-rs in the menubar to allow temporarily or permanently.",
        dev.device_id, dev.port
    );
    notify(session_conn, &summary, &body).await;
}

/// Device-reported names go into notifications. Many notification servers render
/// a subset of HTML in the body, so strip markup and control characters and cap
/// the length, so a device cannot add links or fake text.
fn sanitize_notification_text(s: &str) -> String {
    s.chars()
        .filter(|c| (c.is_ascii_graphic() || *c == ' ') && !matches!(c, '<' | '>' | '&' | '"' | '\''))
        .take(160)
        .collect()
}

async fn notify(session_conn: &Connection, summary: &str, body: &str) {
    let summary = sanitize_notification_text(summary);
    let body = sanitize_notification_text(body);
    let Ok(builder) = Builder::<zbus::Proxy<'_>>::new(session_conn)
        .destination("org.freedesktop.Notifications")
        .and_then(|b| b.path("/org/freedesktop/Notifications"))
        .and_then(|b| b.interface("org.freedesktop.Notifications"))
    else {
        return;
    };
    let Ok(proxy) = builder.build().await else {
        return;
    };
    let actions: Vec<&str> = Vec::new();
    let hints: std::collections::HashMap<&str, zbus::zvariant::Value<'_>> =
        std::collections::HashMap::new();
    let _ = proxy
        .call::<_, _, u32>(
            "Notify",
            &(
                "usbguard-rs",
                0u32,
                "security-medium",
                summary.as_str(),
                body.as_str(),
                actions,
                hints,
                8000i32,
            ),
        )
        .await;
}

async fn dbus_call_interactive<B, R>(
    conn: &Connection,
    method: &str,
    body: &B,
) -> Result<R, String>
where
    B: serde::Serialize + zbus::zvariant::DynamicType,
    R: for<'d> zbus::zvariant::DynamicDeserialize<'d>,
{
    let proxy = Builder::<zbus::Proxy<'_>>::new(conn)
        .destination("org.usbguardrs1")
        .and_then(|b| b.path("/org/usbguardrs1/Manager"))
        .and_then(|b| b.interface("org.usbguardrs1.Manager"))
        .map_err(|e| e.to_string())?
        .build()
        .await
        .map_err(|e| e.to_string())?;

    let reply: Option<R> = proxy
        .call_with_flags(method, MethodFlags::AllowInteractiveAuth.into(), body)
        .await
        .map_err(|e| format!("D-Bus {method} failed: {e}"))?;
    reply.ok_or_else(|| format!("D-Bus {method} returned empty reply"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn notification_text_has_no_markup_or_control_chars() {
        let s = sanitize_notification_text("Dock <a href=\"x\">click</a>\n& 'more'");
        assert_eq!(s, "Dock a href=xclick/a more");
        assert_eq!(sanitize_notification_text(&"x".repeat(500)).len(), 160);
        // Bidi override and zero-width characters are dropped.
        assert_eq!(sanitize_notification_text("Dock\u{202e}kcod\u{200b}"), "Dockkcod");
        assert_eq!(display_safe("A\u{202e}B\nC", 10), "ABC");
    }

    #[test]
    fn parses_daemon_thunderbolt_listing() {
        let raw = r#"{"devices":[{"sysfs_path":"/devices/x/domain0/0-0/0-1","name":"0-1","domain":"domain0","security":"secure","enforced":true,"not_enforced_reason":null,"hash":"sha256:66","unique_id":"d4030000-0080-7708-2297-b11c0a20b021","device_id":"0108:2031","vendor_name":"Example Corp","device_name":"TB4 Dock","generation":4,"authorized":0,"boot":false,"key_supported":true,"key_stored":false,"revocable":false,"decision":{"action":"allow","key":"required","source":"MatchedRule { rule_id: \"dock\" }"},"override":{"action":"allow","expires_in_secs":30},"challenge_failed":false}]}"#;
        let env: ThunderboltEnvelope = serde_json::from_str(raw).unwrap();
        let tb = env.devices.first().unwrap();
        assert!(tb.is_blocked() && tb.is_secure());
        assert_eq!(tb.display_name(), "Example Corp TB4 Dock");
        assert_eq!(tb.short_uuid(), "d4030000");
        assert_eq!(tb.override_info.as_ref().unwrap().expires_in_secs, 30);
        assert_eq!(tb.decision.as_ref().unwrap().key, "required");

        let unenforced = r#"{"devices":[{"sysfs_path":"p","enforced":false,"not_enforced_reason":"the firmware authorizes every device","hash":"h","authorized":1,"decision":null,"override":null}]}"#;
        let env: ThunderboltEnvelope = serde_json::from_str(unenforced).unwrap();
        assert!(!env.devices.first().unwrap().is_blocked());
    }
}
