//! Single-threaded, level-triggered USB and Thunderbolt device reconciler.
//!
//! `/sys/bus/usb/devices` and `/sys/bus/thunderbolt/devices` are the single source
//! of truth. UEvents act purely as wakeup hints, and `reconcile_all()` self-heals
//! after startup or `ENOBUFS`.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;
use std::time::Instant;

use usbguard_core::audit::{AuditEventKind, AuditRecord, PeerIdentity};
use usbguard_core::decision::{decide, decide_present};
use usbguard_core::device::DeviceSnapshot;
use usbguard_core::hash::DeviceHash;
use usbguard_core::policy::{Action, InterfaceAuthorizedDefault, Policy, PolicyRule, PresentAction};
use usbguard_sysfs::policy_fs::{PolicyLoadOptions, append_permanent_rule, append_permanent_thunderbolt_rule};
use usbguard_core::thunderbolt::{
    Authorized, BoltStatus, ChallengeResult, EnforceMode, KeyMode, SecurityLevel,
    ThunderboltDecision, ThunderboltDevice, ThunderboltDeviceStatus, ThunderboltDomain,
    ThunderboltOutcome, ThunderboltPolicy, decide_thunderbolt, desired_boot_acl, parse_device_name,
    render_boot_acl,
};
use usbguard_sysfs::tb_keys::{DisabledKeyStore, ThunderboltKeyStore};
use usbguard_sysfs::{SysFsBackend, SysFsError, ThunderboltBackend};

use crate::overrides::TempOverrides;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconcileMode {
    InitialEnumeration,
    Runtime,
}

/// Maximum number of audit records kept in memory. Older records are dropped in
/// bulk once the cap is reached (they have already been emitted to journald).
pub const MAX_AUDIT_RECORDS: usize = 4096;

pub struct Reconciler<B: SysFsBackend + ThunderboltBackend> {
    backend: B,
    policy: Policy,
    overrides: TempOverrides,
    daemon_identity: PeerIdentity,
    hide_pii: bool,
    audit_log: Vec<AuditRecord>,
    /// Absolute sequence number of `audit_log[0]` (records dropped so far).
    audit_base_seq: usize,
    /// Detects `boltd`. Replaceable for tests.
    bolt_probe: fn() -> BoltStatus,
    /// Last probe result. A probe scans all of `/proc`; caching it keeps a storm of
    /// Thunderbolt uevents from turning into a storm of `/proc` scans.
    bolt_cache: std::cell::Cell<Option<(Instant, BoltStatus)>>,
    /// Boot ACL value written per domain during this run. A target is written at
    /// most once: if the firmware does not keep it, the daemon reports that instead
    /// of rewriting firmware NVM on every pass.
    tb_boot_acl_written: BTreeMap<String, String>,
    /// Last Thunderbolt audit record per domain or device sysfs path, so that
    /// repeated passes only audit changes.
    tb_last_audit: BTreeMap<String, AuditEventKind>,
    /// Secure-connect keys, by `unique_id`.
    tb_keys: Box<dyn ThunderboltKeyStore>,
    /// Devices (path, hash) that failed the key challenge while connected. They
    /// are not challenged again until they reconnect or are enrolled again.
    tb_challenge_failed: HashSet<(String, DeviceHash)>,
    /// Devices (path, hash) enrolled during their current connection.
    tb_enrolled: HashSet<(String, DeviceHash)>,
    /// Temporary Thunderbolt allows/blocks, kept apart from USB overrides so the
    /// USB override API (and its Polkit action) can never authorize PCIe devices.
    tb_overrides: TempOverrides,
}

/// How long a `boltd` probe result is reused.
const BOLT_PROBE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(2);

fn live_bolt_status() -> BoltStatus {
    usbguard_sysfs::thunderbolt::bolt_status(Path::new("/"))
}

impl<B: SysFsBackend + ThunderboltBackend> Reconciler<B> {
    #[must_use]
    pub fn new(backend: B, policy: Policy, daemon_identity: PeerIdentity, hide_pii: bool) -> Self {
        Self {
            backend,
            policy,
            overrides: TempOverrides::new(),
            daemon_identity,
            hide_pii,
            audit_log: Vec::new(),
            audit_base_seq: 0,
            bolt_probe: live_bolt_status,
            bolt_cache: std::cell::Cell::new(None),
            tb_boot_acl_written: BTreeMap::new(),
            tb_last_audit: BTreeMap::new(),
            tb_keys: Box::new(DisabledKeyStore),
            tb_challenge_failed: HashSet::new(),
            tb_enrolled: HashSet::new(),
            tb_overrides: TempOverrides::new(),
        }
    }

    /// Sets the Thunderbolt key store. Until this is called, no keys exist and
    /// none can be enrolled.
    pub fn set_key_store(&mut self, store: Box<dyn ThunderboltKeyStore>) {
        self.tb_keys = store;
    }

    /// Replaces the `boltd` detector (tests).
    pub fn set_bolt_probe(&mut self, probe: fn() -> BoltStatus) {
        self.bolt_probe = probe;
        self.bolt_cache.set(None);
    }

    /// `boltd` state, probed at most every [`BOLT_PROBE_INTERVAL`].
    fn bolt_status(&self, now: Instant) -> BoltStatus {
        if let Some((at, status)) = self.bolt_cache.get()
            && now.saturating_duration_since(at) < BOLT_PROBE_INTERVAL
            && at <= now
        {
            return status;
        }
        let status = (self.bolt_probe)();
        self.bolt_cache.set(Some((now, status)));
        status
    }

    #[must_use]
    pub fn backend(&self) -> &B {
        &self.backend
    }

    #[must_use]
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    #[must_use]
    pub fn overrides_mut(&mut self) -> &mut TempOverrides {
        &mut self.overrides
    }

    /// Currently retained audit records (bounded by [`MAX_AUDIT_RECORDS`]).
    #[must_use]
    pub fn audit_log(&self) -> &[AuditRecord] {
        &self.audit_log
    }

    /// Absolute sequence number that the next pushed audit record will receive.
    #[must_use]
    pub fn audit_next_seq(&self) -> usize {
        self.audit_base_seq.saturating_add(self.audit_log.len())
    }

    /// Retained records with absolute sequence number `>= seq`. Records that were
    /// already dropped from the bounded window are skipped.
    #[must_use]
    pub fn audit_since(&self, seq: usize) -> &[AuditRecord] {
        let start = seq.saturating_sub(self.audit_base_seq);
        self.audit_log.get(start..).unwrap_or(&[])
    }

    fn push_audit(&mut self, record: AuditRecord) {
        if self.audit_log.len() >= MAX_AUDIT_RECORDS {
            let drop_n = MAX_AUDIT_RECORDS / 2;
            self.audit_log.drain(..drop_n);
            self.audit_base_seq = self.audit_base_seq.saturating_add(drop_n);
        }
        self.audit_log.push(record);
    }

    /// Sets an in-memory TTL override, records an attributed audit event, and reconciles.
    pub fn set_temporary_override(
        &mut self,
        actor: PeerIdentity,
        hash: usbguard_core::hash::DeviceHash,
        action: usbguard_core::policy::Action,
        ttl: std::time::Duration,
        reason: String,
        now: Instant,
    ) -> Result<(), SysFsError> {
        // Host controllers (root hubs) are never subject to overrides: blocking one
        // would deauthorize the whole bus, including the keyboard and mouse.
        if self.backend.list_device_paths().is_ok_and(|paths| {
            paths.iter().any(|p| {
                self.backend
                    .read_device(p)
                    .is_ok_and(|d| d.is_controller && d.hash == hash)
            })
        }) {
            return Err(SysFsError::InvalidDevice(String::from(
                "temporary overrides cannot target a USB host controller",
            )));
        }
        if !self.thunderbolt_devices_with_hash(&hash).is_empty() {
            return Err(SysFsError::InvalidDevice(String::from(
                "this is a Thunderbolt device: use the Thunderbolt override instead",
            )));
        }
        self.overrides
            .insert(hash, action, reason.clone(), ttl, now)
            .map_err(|e| SysFsError::InvalidDevice(e.to_owned()))?;
        self.push_audit(AuditRecord {
            actor,
            kind: usbguard_core::audit::AuditEventKind::TemporaryOverrideSet {
                hash: hash.to_string(),
                action,
                ttl_secs: ttl.as_secs(),
                reason,
            },
        });
        self.reconcile_all(ReconcileMode::Runtime, now)
    }

    /// Atomically replaces the active policy (e.g. on `SIGHUP` reload) and audits the event.
    pub fn reload_policy(&mut self, new_policy: Policy, actor: PeerIdentity, now: Instant) -> Result<(), SysFsError> {
        let rule_count = new_policy.rules.len();
        self.policy = new_policy;
        self.push_audit(AuditRecord {
            actor,
            kind: usbguard_core::audit::AuditEventKind::PolicyReloaded {
                rule_count,
                success: true,
            },
        });
        self.reconcile_all(ReconcileMode::Runtime, now)
    }

    /// Reads snapshots of all currently attached USB devices from sysfs.
    pub fn snapshot_devices(&self) -> Result<Vec<DeviceSnapshot>, SysFsError> {
        let paths = self.backend.list_device_paths()?;
        let mut out = Vec::with_capacity(paths.len());
        for p in paths {
            if let Ok(d) = self.backend.read_device(&p) {
                out.push(d);
            }
        }
        Ok(out)
    }

    /// Creates a strict hash- and exact-interface-pinned permanent `allow` rule directly
    /// from the live sysfs snapshot matching `hash`, persists it atomically (mode `0600`)
    /// into the policy file or drop-in directory (`90-gui-allowed.toml`), reloads policy,
    /// and reconciles immediately.
    pub fn allow_device_permanently(
        &mut self,
        actor: PeerIdentity,
        hash: DeviceHash,
        include_port: bool,
        policy_path: &Path,
        load_opts: PolicyLoadOptions,
        now: Instant,
    ) -> Result<String, String> {
        let devices = self.snapshot_devices().map_err(|e| e.to_string())?;
        let Some(dev) = devices.into_iter().find(|d| d.hash == hash) else {
            return Err(format!("no attached USB device matches {hash}"));
        };
        if dev.is_controller {
            return Err(String::from("cannot create permanent device rule for a USB host controller"));
        }

        let safe_port: String = dev
            .port
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let base_id = format!(
            "allow-gui-{}-{safe_port}",
            dev.device_id.to_string().replace(':', "-")
        );
        let rule = PolicyRule::from_device_allow(&dev, base_id, include_port, true);
        let (new_policy, assigned_id) =
            append_permanent_rule(policy_path, load_opts, rule).map_err(|e| e.to_string())?;
        self.push_audit(AuditRecord {
            actor,
            kind: usbguard_core::audit::AuditEventKind::PermanentRuleAdded {
                hash: hash.to_string(),
                rule_id: assigned_id.clone(),
            },
        });
        self.reload_policy(new_policy, actor, now)
            .map_err(|e| e.to_string())?;
        Ok(assigned_id)
    }

    /// Scans all attached USB devices from sysfs and converges them to the policy.
    /// Safe to call at startup and after any netlink `ENOBUFS` overflow.
    ///
    /// Never stops early: a failure on one device (unparseable descriptors, I/O
    /// error, device vanished) is handled fail-closed for THAT device and the pass
    /// continues, so one hostile device cannot leave the remaining devices in a
    /// stale (possibly authorized) state. Per-device failures are reported together
    /// as [`SysFsError::PartialFailure`] after every device has been processed.
    pub fn reconcile_all(&mut self, mode: ReconcileMode, now: Instant) -> Result<(), SysFsError> {
        let _ = self.overrides.prune_expired(now);
        let paths = self.backend.list_device_paths()?;
        let mut failures: Vec<String> = Vec::new();
        for path in paths {
            if let Err(err) = self.reconcile_device(&path, mode, now) {
                failures.push(format!("{path}: {err}"));
            }
        }
        match self.reconcile_thunderbolt(mode, now) {
            Ok(()) => {}
            Err(SysFsError::PartialFailure(detail)) => failures.push(detail),
            Err(err) => failures.push(format!("thunderbolt: {err}")),
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(SysFsError::PartialFailure(failures.join("; ")))
        }
    }

    /// Zero-I/O check called by periodic timers: reconciles ONLY if at least one
    /// temporary override actually expired since the last check.
    pub fn expire_overrides_if_needed(&mut self, now: Instant) -> Result<bool, SysFsError> {
        if self.overrides.is_empty() && self.tb_overrides.is_empty() {
            return Ok(false);
        }
        let usb_expired = self.overrides.prune_expired(now);
        let tb_expired = self.tb_overrides.prune_expired(now);
        if usb_expired {
            self.reconcile_all(ReconcileMode::Runtime, now)?;
            return Ok(true);
        }
        if tb_expired {
            self.reconcile_thunderbolt(ReconcileMode::Runtime, now)?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Reconciles a single sysfs device path.
    ///
    /// Fails closed if reading/parsing the device fails: the device is removed
    /// (`remove = 1`) at runtime, and deauthorized (`authorized = 0`) during initial
    /// enumeration (where it may have been authorized by the kernel before the daemon
    /// started). A device that disappears mid-reconciliation is treated as gone.
    pub fn reconcile_device(
        &mut self,
        sysfs_path: &str,
        mode: ReconcileMode,
        now: Instant,
    ) -> Result<(), SysFsError> {
        let device = match self.backend.read_device(sysfs_path) {
            Ok(d) => d,
            Err(SysFsError::NotFound(_)) => return Ok(()),
            Err(err) => {
                self.fail_closed(sysfs_path, mode);
                return Err(err);
            }
        };

        match self.enforce(sysfs_path, &device, mode, now) {
            Ok(()) | Err(SysFsError::NotFound(_)) => Ok(()),
            Err(err) => {
                if !device.is_controller {
                    self.fail_closed(sysfs_path, mode);
                }
                Err(err)
            }
        }
    }

    fn fail_closed(&mut self, sysfs_path: &str, mode: ReconcileMode) {
        let _ = match mode {
            ReconcileMode::Runtime => self.backend.reject_raw_path(sysfs_path),
            ReconcileMode::InitialEnumeration => self.backend.block_raw_path(sysfs_path),
        };
    }

    /// Converges every Thunderbolt device on an enforced domain to the policy.
    ///
    /// A domain is enforced when `[thunderbolt] enforce = "auto"`, `boltd` is not
    /// running, and its security level is `user` or `secure`. Devices on other
    /// domains are never written. Like the USB pass, one failing device never stops
    /// the pass; failures are reported together as [`SysFsError::PartialFailure`].
    pub fn reconcile_thunderbolt(&mut self, mode: ReconcileMode, now: Instant) -> Result<(), SysFsError> {
        let domains = self.backend.list_thunderbolt_domains()?;
        if domains.is_empty() {
            self.tb_last_audit.clear();
            return Ok(());
        }
        let _ = self.tb_overrides.prune_expired(now);
        let bolt = self.bolt_status(now);
        let tb = self.policy.thunderbolt.clone();

        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut enforced: Vec<ThunderboltDomain> = Vec::new();
        let mut failures: Vec<String> = Vec::new();
        for d in domains {
            let reason = domain_not_enforced_reason(&tb, &bolt, &d);
            let record =
                AuditRecord::thunderbolt_domain_state(self.daemon_identity, &d, reason.map(String::from));
            self.audit_tb_change(d.sysfs_path.clone(), record);
            seen.insert(d.sysfs_path.clone());
            if reason.is_none() {
                let acl_key = format!("{}#boot_acl", d.sysfs_path);
                seen.insert(acl_key.clone());
                if let Err(err) = self.converge_boot_acl(&d, &tb) {
                    self.audit_tb_error(&acl_key, &err);
                    failures.push(format!("{} boot_acl: {err}", d.name));
                }
                enforced.push(d);
            }
        }

        let paths = self.backend.list_thunderbolt_device_paths()?;
        // Device paths that are authorized once this pass has handled them.
        let mut authorized: BTreeSet<String> = BTreeSet::new();
        for path in paths {
            let Some(domain) = enforced
                .iter()
                .find(|d| path.starts_with(&format!("{}/", d.sysfs_path)))
                .cloned()
            else {
                continue;
            };
            seen.insert(path.clone());
            let dev = match self.backend.read_thunderbolt_device(&path) {
                Ok(d) => d,
                Err(SysFsError::NotFound(_)) => continue,
                Err(err) => {
                    // Fail closed: a device that cannot be identified loses its tunnels
                    // where the domain allows it.
                    if domain.deauthorization {
                        let _ = self.backend.deauthorize_thunderbolt(&path);
                    }
                    self.audit_tb_error(&path, &err);
                    failures.push(format!("{path}: {err}"));
                    continue;
                }
            };
            let decision = self.thunderbolt_decision(&tb, &dev, mode, now);
            let parent_ok = parent_is_authorized(&path, &authorized);
            match self.enforce_thunderbolt(&dev, &domain, &decision, mode, parent_ok) {
                Ok(outcome) => {
                    if matches!(
                        outcome,
                        ThunderboltOutcome::Authorized
                            | ThunderboltOutcome::AlreadyAuthorized
                            | ThunderboltOutcome::AuthorizedWithoutKey
                            | ThunderboltOutcome::KeyVerified
                            | ThunderboltOutcome::KeyEnrolled
                            | ThunderboltOutcome::KeptPresent
                            | ThunderboltOutcome::RevokeUnsupported
                    ) {
                        authorized.insert(path.clone());
                    }
                    let record = AuditRecord::thunderbolt_evaluated(
                        self.daemon_identity,
                        &dev,
                        &decision,
                        outcome,
                        self.hide_pii,
                    );
                    self.audit_tb_change(path, record);
                }
                Err(SysFsError::NotFound(_)) => {}
                Err(err) => {
                    self.audit_tb_error(&path, &err);
                    failures.push(format!("{path}: {err}"));
                }
            }
        }

        self.tb_last_audit.retain(|k, _| seen.contains(k));
        // Unplugged (or no longer enforced) devices start over on reconnect.
        self.tb_challenge_failed.retain(|(p, _)| seen.contains(p));
        self.tb_enrolled.retain(|(p, _)| seen.contains(p));
        if failures.is_empty() {
            Ok(())
        } else {
            Err(SysFsError::PartialFailure(failures.join("; ")))
        }
    }

    fn enforce_thunderbolt(
        &mut self,
        dev: &ThunderboltDevice,
        domain: &ThunderboltDomain,
        decision: &ThunderboltDecision,
        mode: ReconcileMode,
        parent_ok: bool,
    ) -> Result<ThunderboltOutcome, SysFsError> {
        let is_authorized = dev.authorized.is_authorized();
        if mode == ReconcileMode::InitialEnumeration
            && is_authorized
            && self.policy.thunderbolt.defaults.present_device_action == PresentAction::Keep
        {
            return Ok(ThunderboltOutcome::KeptPresent);
        }
        if decision.action == Action::Allow {
            if is_authorized {
                let without_required_key = domain.security == SecurityLevel::Secure
                    && decision.key == KeyMode::Required
                    && dev.authorized == Authorized::Yes;
                return Ok(if !without_required_key {
                    ThunderboltOutcome::AlreadyAuthorized
                } else if self.tb_enrolled.contains(&(dev.sysfs_path.clone(), dev.hash)) {
                    // Enrollment writes authorized = 1, not 2.
                    ThunderboltOutcome::KeyEnrolled
                } else {
                    ThunderboltOutcome::AuthorizedWithoutKey
                });
            }
            if !parent_ok {
                return Ok(ThunderboltOutcome::ParentNotAuthorized);
            }
            match (domain.security, decision.key) {
                (SecurityLevel::Secure, KeyMode::Required) => {
                    let id = (dev.sysfs_path.clone(), dev.hash);
                    if self.tb_challenge_failed.contains(&id) {
                        return Ok(ThunderboltOutcome::ChallengeFailed);
                    }
                    if !dev.key_supported {
                        return Ok(ThunderboltOutcome::KeyMissing);
                    }
                    // Policy rules never enroll: without a stored key the device
                    // stays blocked until someone enrolls it interactively.
                    let Some(key) = self.tb_keys.load(&dev.unique_id)? else {
                        return Ok(ThunderboltOutcome::KeyMissing);
                    };
                    match self.backend.challenge_thunderbolt(&dev.sysfs_path, &key) {
                        Ok(ChallengeResult::Accepted) => Ok(ThunderboltOutcome::KeyVerified),
                        Ok(ChallengeResult::Rejected) => {
                            // Final for this connection: never fall back to
                            // authorized = 1 or to a new enrollment.
                            self.tb_challenge_failed.insert(id);
                            Ok(ThunderboltOutcome::ChallengeFailed)
                        }
                        Err(SysFsError::NotFound(p)) => Err(SysFsError::NotFound(p)),
                        Err(err) => {
                            // Other errors (an unexpected errno from the kernel or the
                            // firmware) are also final for this connection, so a
                            // device cannot make the daemon challenge it on every event.
                            self.tb_challenge_failed.insert(id);
                            Err(err)
                        }
                    }
                }
                (SecurityLevel::Secure, KeyMode::None) => {
                    self.backend.authorize_thunderbolt(&dev.sysfs_path, true)?;
                    Ok(ThunderboltOutcome::Authorized)
                }
                _ => {
                    self.backend.authorize_thunderbolt(&dev.sysfs_path, false)?;
                    Ok(ThunderboltOutcome::Authorized)
                }
            }
        } else if !is_authorized {
            Ok(ThunderboltOutcome::Blocked)
        } else if domain.deauthorization {
            self.backend.deauthorize_thunderbolt(&dev.sysfs_path)?;
            Ok(ThunderboltOutcome::Deauthorized)
        } else {
            Ok(ThunderboltOutcome::RevokeUnsupported)
        }
    }

    /// Rewrites the domain's firmware boot ACL when `boot_acl = "clear"|"sync"` and
    /// it differs from the target. Writes nothing when it already matches, so the
    /// firmware's NVM is not rewritten on every pass.
    fn converge_boot_acl(&mut self, d: &ThunderboltDomain, tb: &ThunderboltPolicy) -> Result<(), SysFsError> {
        let Some(current) = &d.boot_acl else {
            return Ok(());
        };
        let secure = d.security == SecurityLevel::Secure;
        let Some((entries, dropped)) = desired_boot_acl(tb.defaults.boot_acl, current, tb, secure) else {
            return Ok(());
        };
        if current.holds_exactly(&entries) {
            return Ok(());
        }
        let value = render_boot_acl(&entries);
        if self.tb_boot_acl_written.get(&d.sysfs_path) == Some(&value) {
            // Written before in this run, and the firmware still reports something
            // else. Do not rewrite NVM on every pass.
            return Err(SysFsError::Io(format!(
                "{}: the firmware did not keep the boot ACL written earlier; not rewriting it",
                d.name
            )));
        }
        self.backend.write_thunderbolt_boot_acl(&d.sysfs_path, &value)?;
        self.tb_boot_acl_written.insert(d.sysfs_path.clone(), value);
        self.push_audit(AuditRecord {
            actor: self.daemon_identity,
            kind: AuditEventKind::ThunderboltBootAclWritten {
                domain: d.name.clone(),
                entries: entries.iter().filter(|e| !e.is_empty()).count(),
                dropped: dropped.len(),
            },
        });
        Ok(())
    }

    /// Policy decision, or the active temporary override at runtime. An override
    /// `allow` authorizes without a key and never enrolls.
    fn thunderbolt_decision(
        &self,
        tb: &ThunderboltPolicy,
        dev: &ThunderboltDevice,
        mode: ReconcileMode,
        now: Instant,
    ) -> ThunderboltDecision {
        if mode == ReconcileMode::Runtime
            && let Some(ov) = self.tb_overrides.get_active(&dev.hash, now)
        {
            return ThunderboltDecision {
                action: if ov.action == Action::Allow {
                    Action::Allow
                } else {
                    Action::Block
                },
                key: KeyMode::None,
                source: usbguard_core::decision::DecisionSource::TemporaryOverride { reason: ov.reason },
            };
        }
        decide_thunderbolt(tb, dev)
    }

    /// Every attached Thunderbolt device with `hash`.
    fn thunderbolt_devices_with_hash(&self, hash: &DeviceHash) -> Vec<ThunderboltDevice> {
        let Ok(paths) = self.backend.list_thunderbolt_device_paths() else {
            return Vec::new();
        };
        paths
            .iter()
            .filter_map(|p| self.backend.read_thunderbolt_device(p).ok())
            .filter(|d| &d.hash == hash)
            .collect()
    }

    /// The one attached Thunderbolt device with `hash`. Two attached devices with
    /// the same identity (for example a device and a copy of it) cannot be told
    /// apart in a prompt, so actions on that hash are refused.
    fn find_thunderbolt_device(&self, hash: &DeviceHash) -> Result<ThunderboltDevice, String> {
        let mut found = self.thunderbolt_devices_with_hash(hash);
        match found.len() {
            0 => Err(format!("no attached Thunderbolt device matches {hash}")),
            1 => found.pop().ok_or_else(|| String::from("internal error")),
            n => Err(format!(
                "{n} attached Thunderbolt devices report the same identity {hash}; \
disconnect all but one (one of them may be a copy)"
            )),
        }
    }

    /// Device and domain for a Polkit prompt: no `boltd` probe, no key store.
    pub fn thunderbolt_prompt_info(&self, hash: &DeviceHash) -> Option<(ThunderboltDevice, ThunderboltDomain, bool)> {
        let dev = self.find_thunderbolt_device(hash).ok()?;
        let domain = self
            .backend
            .list_thunderbolt_domains()
            .ok()?
            .into_iter()
            .find(|d| dev.sysfs_path.starts_with(&format!("{}/", d.sysfs_path)))?;
        let failed = self.tb_challenge_failed.contains(&(dev.sysfs_path.clone(), dev.hash));
        Some((dev, domain, failed))
    }

    /// Temporary `allow` or `block` for an attached Thunderbolt device. Kept
    /// apart from USB overrides (different store, audit record and Polkit action).
    pub fn set_thunderbolt_override(
        &mut self,
        actor: PeerIdentity,
        hash: DeviceHash,
        action: Action,
        ttl: std::time::Duration,
        reason: String,
        now: Instant,
    ) -> Result<(), String> {
        if action == Action::Reject {
            return Err(String::from("Thunderbolt overrides are allow or block"));
        }
        let dev = self.find_thunderbolt_device(&hash)?;
        if action == Action::Allow && self.tb_challenge_failed.contains(&(dev.sysfs_path.clone(), dev.hash)) {
            // The device answered the key challenge wrongly: the clearest sign of a
            // copy of an enrolled device. Do not let a temporary allow (which skips
            // the key check) override that.
            return Err(String::from(
                "this device failed its key check (it may be a copy of the enrolled device); \
reconnect it, or run `usbguard-cli thunderbolt forget` and enroll it again",
            ));
        }
        self.tb_overrides
            .insert(hash, action, reason.clone(), ttl, now)
            .map_err(str::to_owned)?;
        self.push_audit(AuditRecord {
            actor,
            kind: AuditEventKind::ThunderboltOverrideSet {
                hash: if self.hide_pii {
                    String::from("<redacted>")
                } else {
                    hash.to_string()
                },
                action,
                ttl_secs: ttl.as_secs(),
                reason,
            },
        });
        // Report device failures through the audit log; the override itself is set.
        let _ = self.reconcile_thunderbolt(ReconcileMode::Runtime, now);
        Ok(())
    }

    /// Permanently allows an attached Thunderbolt device: writes a rule pinned to
    /// its `unique_id` and IDs (unless a rule already allows it), reloads the
    /// policy, and on an enforced `secure` domain enrolls a key. Returns the id of
    /// the rule that allows the device.
    pub fn allow_thunderbolt_permanently(
        &mut self,
        actor: PeerIdentity,
        hash: DeviceHash,
        policy_path: &Path,
        load_opts: PolicyLoadOptions,
        now: Instant,
    ) -> Result<String, String> {
        let dev = self.find_thunderbolt_device(&hash)?;
        let domain = self
            .backend
            .list_thunderbolt_domains()
            .map_err(|e| e.to_string())?
            .into_iter()
            .find(|d| dev.sysfs_path.starts_with(&format!("{}/", d.sysfs_path)))
            .ok_or_else(|| String::from("device is not under a known Thunderbolt domain"))?;
        let secure_capable = domain.security == SecurityLevel::Secure && dev.key_supported;
        // An explicit permanent allow replaces any temporary allow/block.
        self.tb_overrides.remove(&hash);

        let existing = decide_thunderbolt(&self.policy.thunderbolt, &dev);
        let rule_id = match (&existing.action, &existing.source) {
            (Action::Allow, usbguard_core::decision::DecisionSource::MatchedRule { rule_id }) => rule_id.clone(),
            _ => {
                let key = if domain.security == SecurityLevel::Secure && !dev.key_supported {
                    KeyMode::None
                } else {
                    KeyMode::Required
                };
                let id = format!(
                    "allow-gui-tb-{}",
                    dev.unique_id.split('-').next().unwrap_or("device")
                );
                let rule = usbguard_core::thunderbolt::ThunderboltRule::from_device_allow(&dev, id, key);
                let (new_policy, assigned) =
                    append_permanent_thunderbolt_rule(policy_path, load_opts, rule).map_err(|e| e.to_string())?;
                self.push_audit(AuditRecord {
                    actor,
                    kind: AuditEventKind::PermanentRuleAdded {
                        hash: if self.hide_pii {
                            String::from("<redacted>")
                        } else {
                            hash.to_string()
                        },
                        rule_id: assigned.clone(),
                    },
                });
                // A failing device must not hide that the rule was written.
                let _ = self.reload_policy(new_policy, actor, now);
                assigned
            }
        };

        // Apply the rule (and the removed override); then re-read, since this may
        // have authorized the device (user level).
        let _ = self.reconcile_thunderbolt(ReconcileMode::Runtime, now);
        let dev = self.find_thunderbolt_device(&hash).unwrap_or(dev);
        if self.tb_challenge_failed.contains(&(dev.sysfs_path.clone(), dev.hash)) {
            return Err(format!(
                "rule {rule_id} allows the device, but it failed its key check (it may be a copy); \
it stays blocked until reconnected"
            ));
        }
        let decision = decide_thunderbolt(&self.policy.thunderbolt, &dev);
        if secure_capable
            && decision.action == Action::Allow
            && decision.key == KeyMode::Required
            && !dev.authorized.is_authorized()
            && !self.tb_keys.contains(&dev.unique_id).unwrap_or(false)
        {
            self.enroll_thunderbolt(actor, hash)
                .map_err(|e| format!("rule {rule_id} allows the device, but key enrollment failed: {e}"))?;
        }
        Ok(rule_id)
    }

    /// Every Thunderbolt device on every domain, with its policy state. Devices
    /// that cannot be read are left out.
    pub fn list_thunderbolt_devices(&self, now: Instant) -> Result<Vec<ThunderboltDeviceStatus>, SysFsError> {
        let domains = self.backend.list_thunderbolt_domains()?;
        if domains.is_empty() {
            return Ok(Vec::new());
        }
        let bolt = self.bolt_status(now);
        let tb = &self.policy.thunderbolt;
        let mut out = Vec::new();
        for path in self.backend.list_thunderbolt_device_paths()? {
            let Some(domain) = domains
                .iter()
                .find(|d| path.starts_with(&format!("{}/", d.sysfs_path)))
            else {
                continue;
            };
            let Ok(dev) = self.backend.read_thunderbolt_device(&path) else {
                continue;
            };
            let reason = domain_not_enforced_reason(tb, &bolt, domain);
            let decision = reason
                .is_none()
                .then(|| self.thunderbolt_decision(tb, &dev, ReconcileMode::Runtime, now));
            let override_action = self.tb_overrides.get_active(&dev.hash, now).map(|ov| {
                (ov.action, self.tb_overrides.remaining_secs(&dev.hash, now))
            });
            out.push(ThunderboltDeviceStatus {
                domain: domain.name.clone(),
                security: domain.security,
                not_enforced_reason: reason.map(String::from),
                revocable: domain.deauthorization,
                key_stored: self.tb_keys.contains(&dev.unique_id).ok(),
                decision,
                override_action,
                challenge_failed: self.tb_challenge_failed.contains(&(dev.sysfs_path.clone(), dev.hash)),
                device: dev,
            });
        }
        Ok(out)
    }

    /// Interactive secure-connect enrollment for the device with `hash`.
    ///
    /// Requirements: the device is on an enforced `secure` domain, is not
    /// authorized, supports secure connect, its parent is authorized, and the
    /// policy allows it with `key = "required"`. A new random key is stored first,
    /// then written to the device with `authorized = 1`. If the device write
    /// fails, the previous key (or none) is restored. Returns the `unique_id`.
    pub fn enroll_thunderbolt(&mut self, actor: PeerIdentity, hash: DeviceHash) -> Result<String, String> {
        let tb = self.policy.thunderbolt.clone();
        let bolt = self.bolt_status(Instant::now());
        let domains = self.backend.list_thunderbolt_domains().map_err(|e| e.to_string())?;
        let paths = self.backend.list_thunderbolt_device_paths().map_err(|e| e.to_string())?;
        let dev = self.find_thunderbolt_device(&hash)?;
        let domain = domains
            .iter()
            .find(|d| dev.sysfs_path.starts_with(&format!("{}/", d.sysfs_path)))
            .ok_or_else(|| String::from("device is not under a known Thunderbolt domain"))?;
        if let Some(reason) = domain_not_enforced_reason(&tb, &bolt, domain) {
            return Err(format!("{}: not enforced ({reason})", domain.name));
        }
        if domain.security != SecurityLevel::Secure {
            return Err(format!(
                "{}: security level is {}; keys are used only at level secure",
                domain.name, domain.security
            ));
        }
        if dev.authorized.is_authorized() {
            return Err(String::from(
                "device is already authorized; the kernel accepts a new key only before authorization (reconnect it first)",
            ));
        }
        if !dev.key_supported {
            return Err(String::from("device does not support secure connect"));
        }
        let decision = decide_thunderbolt(&tb, &dev);
        if decision.action != Action::Allow || decision.key != KeyMode::Required {
            return Err(String::from(
                "the policy must allow this device with key = \"required\" before it can be enrolled",
            ));
        }
        if !self.tb_parent_authorized(&dev.sysfs_path, &paths) {
            return Err(String::from("the device's parent is not authorized"));
        }

        let previous = self.tb_keys.load(&dev.unique_id).map_err(|e| e.to_string())?;
        let key = self.tb_keys.generate().map_err(|e| e.to_string())?;
        self.tb_keys.store(&dev.unique_id, &key).map_err(|e| e.to_string())?;
        if let Err(err) = self.backend.enroll_thunderbolt(&dev.sysfs_path, &key) {
            let restored = match &previous {
                Some(old) => self.tb_keys.store(&dev.unique_id, old),
                None => self.tb_keys.remove(&dev.unique_id).map(|_| ()),
            };
            let note = match restored {
                Ok(()) => String::new(),
                Err(e) => format!(" (restoring the previous key also failed: {e})"),
            };
            return Err(format!("enrollment failed: {err}{note}"));
        }
        let id = (dev.sysfs_path.clone(), dev.hash);
        self.tb_challenge_failed.remove(&id);
        self.tb_enrolled.insert(id);
        self.push_audit(AuditRecord::thunderbolt_key_enrolled(actor, &dev, self.hide_pii));
        // Children may now be authorized; the pass also records key_enrolled.
        let _ = self.reconcile_thunderbolt(ReconcileMode::Runtime, Instant::now());
        Ok(dev.unique_id)
    }

    /// Parent is the host router, or an authorized device.
    fn tb_parent_authorized(&self, path: &str, paths: &[String]) -> bool {
        let Some((parent, _)) = path.rsplit_once('/') else {
            return false;
        };
        match parse_device_name(parent.rsplit('/').next().unwrap_or_default()) {
            Some((_, 0)) => true,
            Some(_) => paths.iter().any(|p| p == parent)
                && self
                    .backend
                    .read_thunderbolt_device(parent)
                    .is_ok_and(|d| d.authorized.is_authorized()),
            None => false,
        }
    }

    /// Pushes `record` unless the last record for `key` was equivalent. Writing an
    /// authorization and then seeing it applied counts as the same state.
    fn audit_tb_change(&mut self, key: String, record: AuditRecord) {
        let normalized = normalize_tb_kind(&record.kind);
        if self.tb_last_audit.get(&key) == Some(&normalized) {
            return;
        }
        self.tb_last_audit.insert(key, normalized);
        self.push_audit(record);
    }

    fn audit_tb_error(&mut self, path: &str, err: &SysFsError) {
        let error = if self.hide_pii {
            redact_uuids(&err.to_string())
        } else {
            err.to_string()
        };
        let record = AuditRecord {
            actor: self.daemon_identity,
            kind: AuditEventKind::ThunderboltError {
                sysfs_path: path.to_owned(),
                error,
            },
        };
        self.audit_tb_change(path.to_owned(), record);
    }

    /// Effective `interface_authorized_default` written to controllers.
    ///
    /// Any rule restricting interfaces (`allow_interfaces`) relies on interfaces being
    /// created deauthorized: with `all`, the kernel binds drivers (e.g. `usbhid`) on
    /// every interface the instant the device is authorized, before the daemon can
    /// deauthorize the blocked ones. Such policies are therefore forced to `none`.
    fn effective_interface_default(&self) -> InterfaceAuthorizedDefault {
        if self.policy.rules.iter().any(|r| r.allow_interfaces.is_some()) {
            InterfaceAuthorizedDefault::None
        } else {
            self.policy.defaults.interface_authorized_default
        }
    }

    fn enforce(
        &mut self,
        sysfs_path: &str,
        device: &DeviceSnapshot,
        mode: ReconcileMode,
        now: Instant,
    ) -> Result<(), SysFsError> {
        if device.is_controller {
            self.backend.set_controller_defaults(
                sysfs_path,
                self.policy.defaults.controller_authorized_default,
                self.effective_interface_default(),
            )?;
        }

        // Controllers ignore temporary overrides (see `set_temporary_override`).
        let decision = if device.is_controller {
            decide_present(&self.policy, device)
        } else {
            match mode {
                ReconcileMode::InitialEnumeration => decide_present(&self.policy, device),
                ReconcileMode::Runtime => {
                    let ov = self.overrides.get_active(&device.hash, now);
                    decide(&self.policy, device, ov.as_ref())
                }
            }
        };

        // Never rewrite `authorized` on an already-authorized host controller when
        // `present_controller_action = "keep"` is in effect.
        let skip_keep_controller = device.is_controller
            && device.authorized
            && decision.source == usbguard_core::decision::DecisionSource::PresentPolicy
            && self.policy.defaults.present_controller_action
                == usbguard_core::policy::PresentAction::Keep;

        if !skip_keep_controller {
            self.backend.apply_decision(sysfs_path, &decision)?;
        }
        self.push_audit(AuditRecord::device_evaluated(
            self.daemon_identity,
            device,
            &decision,
            self.hide_pii,
        ));
        Ok(())
    }
}

/// `true` when the parent of the Thunderbolt device at `path` is the host router or
/// a device authorized earlier in this pass (parents are listed before children).
fn parent_is_authorized(path: &str, authorized: &BTreeSet<String>) -> bool {
    let Some((parent, _)) = path.rsplit_once('/') else {
        return false;
    };
    let parent_name = parent.rsplit('/').next().unwrap_or_default();
    match parse_device_name(parent_name) {
        Some((_, 0)) => true,
        Some(_) => authorized.contains(parent),
        None => false,
    }
}

/// Replaces every UUID-shaped substring (key file names, device ids) with
/// `<redacted>`, for audit records when `hide_pii` is set.
fn redact_uuids(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let end = i.saturating_add(36);
        if let Some(window) = s.get(i..end)
            && usbguard_core::thunderbolt::normalize_uuid(window).is_some()
        {
            out.push_str("<redacted>");
            i = end;
            continue;
        }
        let ch_len = s.get(i..).and_then(|t| t.chars().next()).map_or(1, char::len_utf8);
        if let Some(chunk) = s.get(i..i.saturating_add(ch_len)) {
            out.push_str(chunk);
        }
        i = i.saturating_add(ch_len);
    }
    out
}

/// Why the daemon does not enforce policy on `d`, or `None` when it does.
fn domain_not_enforced_reason(
    tb: &ThunderboltPolicy,
    bolt: &BoltStatus,
    d: &ThunderboltDomain,
) -> Option<&'static str> {
    if tb.defaults.enforce == EnforceMode::Off {
        Some("enforce = \"off\" in [thunderbolt]")
    } else if bolt.running {
        Some("boltd is running")
    } else {
        d.security.not_enforceable_reason()
    }
}

/// Collapses "just written" outcomes into the state they produce, for audit dedup.
fn normalize_tb_kind(kind: &AuditEventKind) -> AuditEventKind {
    let mut k = kind.clone();
    if let AuditEventKind::ThunderboltEvaluated { outcome, .. } = &mut k {
        *outcome = match *outcome {
            ThunderboltOutcome::Authorized
            | ThunderboltOutcome::KeyVerified
            | ThunderboltOutcome::KeyEnrolled => ThunderboltOutcome::AlreadyAuthorized,
            ThunderboltOutcome::Deauthorized => ThunderboltOutcome::Blocked,
            other => other,
        };
    }
    k
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::time::Duration;

    use usbguard_core::device::RawSysFsDeviceData;
    use usbguard_core::hash::compute_parent_path_hash;
    use usbguard_core::policy::{Action, InterfaceMatcher, Policy, PolicyRule};
    use usbguard_core::usb::{DeviceIdPattern, InterfacePattern};
    use usbguard_sysfs::SysFsError;
    use usbguard_sysfs::mock::MockSysFs;

    use super::*;

    fn composite_yubikey_descriptors() -> Vec<u8> {
        let mut d = Vec::new();
        // Device descriptor (18 bytes): VID=0x1050, PID=0x0407
        d.extend_from_slice(&[
            18, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 64, 0x50, 0x10, 0x07, 0x04, 0x00, 0x05, 1, 2,
            3, 1,
        ]);
        // Configuration descriptor (9 bytes)
        d.extend_from_slice(&[9, 0x02, 27, 0, 2, 1, 0, 0x80, 50]);
        // Interface 0: HID Keyboard (03:01:01)
        d.extend_from_slice(&[9, 0x04, 0, 0, 0, 0x03, 0x01, 0x01, 0]);
        // Interface 1: CCID Smartcard (0b:00:00)
        d.extend_from_slice(&[9, 0x04, 1, 0, 0, 0x0b, 0x00, 0x00, 0]);
        d
    }

    #[test]
    fn per_interface_authorization_allows_ccid_while_blocking_hid() {
        let mut sysfs = MockSysFs::new();
        sysfs.insert_device(RawSysFsDeviceData {
            sysfs_path: "/devices/pci0/usb1/1-1".into(),
            port: "1-1".into(),
            name: "YubiKey".into(),
            serial: "12345678".into(),
            connect_type: "hotplug".into(),
            parent_hash: compute_parent_path_hash("/devices/pci0"),
            authorized: false,
            raw_descriptors: composite_yubikey_descriptors(),
        });

        let policy = Policy {
            rules: vec![PolicyRule {
                id: "yubikey-ccid-only".into(),
                action: Action::Allow,
                device_id: Some(DeviceIdPattern::new(Some(0x1050), Some(0x0407)).unwrap()),
                name: None,
                serial: Some("12345678".into()),
                hash: None,
                parent_hash: None,
                via_port: None,
                connect_type: None,
                interfaces: Some(InterfaceMatcher::Exact(vec![
                    InterfacePattern::parse("03:01:01").unwrap(),
                    InterfacePattern::parse("0b:00:00").unwrap(),
                ])),
                allow_interfaces: Some(vec![InterfacePattern::parse("0b:00:00").unwrap()]),
            }],
            ..Policy::default()
        };

        let actor = PeerIdentity {
            uid: 0,
            gid: 0,
            pid: 100,
        };
        let mut reconciler = Reconciler::new(sysfs, policy, actor, false);
        reconciler
            .reconcile_all(ReconcileMode::Runtime, Instant::now())
            .unwrap();

        let entry = reconciler
            .backend()
            .devices
            .get("/devices/pci0/usb1/1-1")
            .unwrap();
        assert!(entry.raw.authorized);
        assert_eq!(entry.interface_auth.get(&0), Some(&false)); // HID keyboard stays blocked!
        assert_eq!(entry.interface_auth.get(&1), Some(&true)); // CCID smartcard allowed!
    }

    #[test]
    fn temporary_override_expires_and_never_mutates_policy() {
        let mut sysfs = MockSysFs::new();
        sysfs.insert_device(RawSysFsDeviceData {
            sysfs_path: "/devices/pci0/usb1/1-2".into(),
            port: "1-2".into(),
            name: "Unknown Drive".into(),
            serial: "SN999".into(),
            connect_type: "hotplug".into(),
            parent_hash: compute_parent_path_hash("/devices/pci0"),
            authorized: false,
            raw_descriptors: composite_yubikey_descriptors(),
        });

        let snap = sysfs.read_device("/devices/pci0/usb1/1-2").unwrap();
        let actor = PeerIdentity {
            uid: 0,
            gid: 0,
            pid: 100,
        };
        let mut reconciler = Reconciler::new(sysfs, Policy::default(), actor, false);
        let t0 = Instant::now();

        reconciler
            .overrides_mut()
            .insert(
                snap.hash,
                Action::Allow,
                "one-off admin approval".into(),
                Duration::from_secs(60),
                t0,
            )
            .unwrap();

        // Active before expiry
        reconciler
            .reconcile_all(ReconcileMode::Runtime, t0 + Duration::from_secs(10))
            .unwrap();
        assert!(
            reconciler
                .backend()
                .devices
                .get("/devices/pci0/usb1/1-2")
                .unwrap()
                .raw
                .authorized
        );

        // Automatically revoked after expiry; policy remains empty
        reconciler
            .reconcile_all(ReconcileMode::Runtime, t0 + Duration::from_secs(61))
            .unwrap();
        assert!(
            !reconciler
                .backend()
                .devices
                .get("/devices/pci0/usb1/1-2")
                .unwrap()
                .raw
                .authorized
        );
    }

    #[test]
    fn initial_enumeration_and_policy_reload_are_audited() {
        let mut sysfs = MockSysFs::new();
        sysfs.insert_device(RawSysFsDeviceData {
            sysfs_path: "/devices/pci0/usb1/1-3".into(),
            port: "1-3".into(),
            name: "Keyboard".into(),
            serial: "KB1".into(),
            connect_type: "hotplug".into(),
            parent_hash: compute_parent_path_hash("/devices/pci0"),
            authorized: false,
            raw_descriptors: composite_yubikey_descriptors(),
        });

        let actor = PeerIdentity {
            uid: 0,
            gid: 0,
            pid: 200,
        };
        let mut reconciler = Reconciler::new(sysfs, Policy::default(), actor, true);
        let now = Instant::now();
        reconciler
            .reconcile_all(ReconcileMode::InitialEnumeration, now)
            .unwrap();
        assert_eq!(reconciler.audit_log().len(), 1);
        assert!(
            reconciler
                .audit_log()
                .first()
                .unwrap()
                .to_json_line()
                .contains(r#""serial":"<redacted>""#)
        );

        reconciler.reload_policy(Policy::default(), actor, now).unwrap();
        assert_eq!(reconciler.audit_log().len(), 3);
    }

    #[test]
    fn allow_device_permanently_writes_dropin_and_authorizes_device() {
        let mut sysfs = MockSysFs::new();
        sysfs.insert_device(RawSysFsDeviceData {
            sysfs_path: "/devices/pci0/usb1/1-4".into(),
            port: "1-4".into(),
            name: "YubiKey 5".into(),
            serial: "998877".into(),
            connect_type: "hotplug".into(),
            parent_hash: compute_parent_path_hash("/devices/pci0"),
            authorized: false,
            raw_descriptors: composite_yubikey_descriptors(),
        });
        let snap = sysfs.read_device("/devices/pci0/usb1/1-4").unwrap();

        let dir = std::env::temp_dir().join(format!(
            "usbguard-rs-perm-reconciler-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        usbguard_sysfs::policy_fs::write_policy_atomic(
            &dir.join("10-base.toml"),
            "version = 1\n[defaults]\nimplicit_action = \"block\"\n",
        )
        .unwrap();

        let opts = PolicyLoadOptions {
            check_permissions: true,
            require_root_owned: false,
        };
        let actor = PeerIdentity {
            uid: 1000,
            gid: 1000,
            pid: 555,
        };
        let mut reconciler = Reconciler::new(sysfs, Policy::default(), actor, false);
        let now = Instant::now();
        reconciler
            .reconcile_all(ReconcileMode::Runtime, now)
            .unwrap();
        assert!(!reconciler.backend().devices.get("/devices/pci0/usb1/1-4").unwrap().raw.authorized);

        let rule_id = reconciler
            .allow_device_permanently(actor, snap.hash, false, &dir, opts, now)
            .unwrap();
        assert!(rule_id.starts_with("allow-gui-1050-0407-1-4"));
        assert!(reconciler.backend().devices.get("/devices/pci0/usb1/1-4").unwrap().raw.authorized);
        assert!(dir.join(usbguard_sysfs::policy_fs::GUI_DROPIN_FILENAME).exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reload_policy_and_overrides_never_block_host_controllers() {
        let mut hub_desc = vec![
            18, 1, 0x00, 0x02, 0x09, 0x00, 0x01, 64, 0x6b, 0x1d, 0x02, 0x00, 0x00, 0x06, 0, 0, 0,
            1,
        ];
        hub_desc.extend_from_slice(&[9, 2, 18, 0, 1, 1, 0, 0xe0, 0]);
        hub_desc.extend_from_slice(&[9, 4, 0, 0, 1, 0x09, 0x00, 0x00, 0]);

        let mut sysfs = MockSysFs::new();
        sysfs.insert_device(RawSysFsDeviceData {
            sysfs_path: "/devices/pci0/usb1".into(),
            port: "usb1".into(),
            name: "xHCI Host Controller".into(),
            serial: "0000:00:14.0".into(),
            connect_type: "".into(),
            parent_hash: compute_parent_path_hash("/devices/pci0"),
            authorized: true,
            raw_descriptors: hub_desc,
        });

        let actor = PeerIdentity {
            uid: 0,
            gid: 0,
            pid: 1,
        };
        let mut reconciler = Reconciler::new(sysfs, Policy::default(), actor, false);
        let now = Instant::now();
        reconciler
            .reconcile_all(ReconcileMode::InitialEnumeration, now)
            .unwrap();
        assert!(reconciler.backend().devices.get("/devices/pci0/usb1").unwrap().raw.authorized);

        // Reloading policy (which has zero controller rules!) MUST keep usb1 authorized.
        reconciler.reload_policy(Policy::default(), actor, now).unwrap();
        assert!(reconciler.backend().devices.get("/devices/pci0/usb1").unwrap().raw.authorized);

        // A Block/Reject override aimed at the controller is refused and has no effect.
        let ctrl_hash = reconciler.backend().read_device("/devices/pci0/usb1").unwrap().hash;
        for action in [Action::Block, Action::Reject] {
            let res = reconciler.set_temporary_override(
                actor,
                ctrl_hash,
                action,
                Duration::from_secs(60),
                String::from("test"),
                now,
            );
            assert!(res.is_err(), "override on controller must be rejected");
        }
        reconciler.reconcile_all(ReconcileMode::Runtime, now).unwrap();
        assert!(reconciler.backend().devices.get("/devices/pci0/usb1").unwrap().raw.authorized);
    }

    fn device(path: &str, port: &str, serial: &str, authorized: bool, desc: Vec<u8>) -> RawSysFsDeviceData {
        RawSysFsDeviceData {
            sysfs_path: path.into(),
            port: port.into(),
            name: "Dev".into(),
            serial: serial.into(),
            connect_type: "hotplug".into(),
            parent_hash: compute_parent_path_hash("/devices/pci0"),
            authorized,
            raw_descriptors: desc,
        }
    }

    #[test]
    fn one_unparseable_device_does_not_stop_reconciliation_and_is_blocked_at_startup() {
        let mut sysfs = MockSysFs::new();
        // Sorts first (shortest path) and has an unparseable descriptor blob.
        sysfs.insert_device(device("/devices/pci0/usb1/1-1", "1-1", "BAD", true, vec![1, 1]));
        // Authorized by the kernel at boot; policy (implicit block) must still apply.
        sysfs.insert_device(device(
            "/devices/pci0/usb1/1-10",
            "1-10",
            "KB1",
            true,
            composite_yubikey_descriptors(),
        ));
        let actor = PeerIdentity { uid: 0, gid: 0, pid: 1 };
        let mut rec = Reconciler::new(sysfs, Policy::default(), actor, false);
        let res = rec.reconcile_all(ReconcileMode::InitialEnumeration, Instant::now());
        assert!(matches!(res, Err(SysFsError::PartialFailure(_))), "got {res:?}");

        let bad = rec.backend().devices.get("/devices/pci0/usb1/1-1").unwrap();
        assert!(!bad.raw.authorized, "unparseable device must be deauthorized");
        let later = rec.backend().devices.get("/devices/pci0/usb1/1-10").unwrap();
        assert!(!later.raw.authorized, "devices after the bad one must still be reconciled");
    }

    #[test]
    fn allow_interfaces_cannot_be_bypassed_via_alternate_setting_order() {
        let mut d = vec![
            18u8, 1, 0, 2, 0, 0, 0, 64, 0x50, 0x10, 0x07, 0x04, 0, 5, 1, 2, 3, 1,
        ];
        d.extend_from_slice(&[9, 2, 27, 0, 1, 1, 0, 0x80, 50]);
        // Interface 0 alt 1 = CCID listed FIRST, interface 0 alt 0 = HID keyboard second.
        d.extend_from_slice(&[9, 4, 0, 1, 0, 0x0b, 0, 0, 0]);
        d.extend_from_slice(&[9, 4, 0, 0, 0, 0x03, 1, 1, 0]);

        let mut sysfs = MockSysFs::new();
        sysfs.insert_device(device("/devices/pci0/usb1/1-1", "1-1", "12345678", false, d));
        let policy = Policy {
            rules: vec![PolicyRule {
                id: "yubikey-ccid-only".into(),
                action: Action::Allow,
                device_id: Some(DeviceIdPattern::new(Some(0x1050), Some(0x0407)).unwrap()),
                name: None,
                serial: Some("12345678".into()),
                hash: None,
                parent_hash: None,
                via_port: None,
                connect_type: None,
                interfaces: Some(InterfaceMatcher::Exact(vec![
                    InterfacePattern::parse("03:01:01").unwrap(),
                    InterfacePattern::parse("0b:00:00").unwrap(),
                ])),
                allow_interfaces: Some(vec![InterfacePattern::parse("0b:00:00").unwrap()]),
            }],
            ..Policy::default()
        };
        let actor = PeerIdentity { uid: 0, gid: 0, pid: 1 };
        let mut rec = Reconciler::new(sysfs, policy, actor, false);
        rec.reconcile_all(ReconcileMode::Runtime, Instant::now()).unwrap();
        let entry = rec.backend().devices.get("/devices/pci0/usb1/1-1").unwrap();
        assert_eq!(
            entry.interface_auth.get(&0),
            Some(&false),
            "interface 0 has a HID keyboard altsetting and must stay deauthorized"
        );
    }

    #[test]
    fn allow_interfaces_rules_force_interface_authorized_default_none() {
        let mut hub_desc = vec![
            18, 1, 0x00, 0x02, 0x09, 0x00, 0x01, 64, 0x6b, 0x1d, 0x02, 0x00, 0x00, 0x06, 0, 0, 0,
            1,
        ];
        hub_desc.extend_from_slice(&[9, 2, 18, 0, 1, 1, 0, 0xe0, 0]);
        hub_desc.extend_from_slice(&[9, 4, 0, 0, 1, 0x09, 0x00, 0x00, 0]);
        let mut sysfs = MockSysFs::new();
        sysfs.insert_device(device("/devices/pci0/usb1", "usb1", "0000:00:14.0", true, hub_desc));

        let mut policy = Policy::default();
        policy.defaults.interface_authorized_default =
            usbguard_core::policy::InterfaceAuthorizedDefault::All;
        policy.rules.push(PolicyRule {
            id: "r".into(),
            action: Action::Allow,
            device_id: None,
            name: None,
            serial: None,
            hash: None,
            parent_hash: None,
            via_port: None,
            connect_type: None,
            interfaces: None,
            allow_interfaces: Some(vec![InterfacePattern::parse("0b:00:00").unwrap()]),
        });
        let actor = PeerIdentity { uid: 0, gid: 0, pid: 1 };
        let mut rec = Reconciler::new(sysfs, policy, actor, false);
        rec.reconcile_all(ReconcileMode::InitialEnumeration, Instant::now()).unwrap();
        let ctrl = rec.backend().devices.get("/devices/pci0/usb1").unwrap();
        assert_eq!(
            ctrl.controller_interface_default,
            Some(usbguard_core::policy::InterfaceAuthorizedDefault::None)
        );
    }

    #[test]
    fn audit_log_is_bounded_and_sequence_numbers_stay_monotonic() {
        let mut sysfs = MockSysFs::new();
        sysfs.insert_device(device(
            "/devices/pci0/usb1/1-1",
            "1-1",
            "S",
            false,
            composite_yubikey_descriptors(),
        ));
        let actor = PeerIdentity { uid: 0, gid: 0, pid: 1 };
        let mut rec = Reconciler::new(sysfs, Policy::default(), actor, false);
        let now = Instant::now();
        let mut seen = 0usize;
        for _ in 0..(MAX_AUDIT_RECORDS * 3) {
            rec.reconcile_all(ReconcileMode::Runtime, now).unwrap();
            seen = seen.saturating_add(rec.audit_since(seen).len());
            assert_eq!(seen, rec.audit_next_seq());
        }
        assert!(rec.audit_log().len() <= MAX_AUDIT_RECORDS);
        assert_eq!(rec.audit_next_seq(), MAX_AUDIT_RECORDS * 3);
    }

    // ---------------------------------------------------------------- Thunderbolt

    #[allow(clippy::indexing_slicing)]
    mod thunderbolt {
        use usbguard_core::audit::AuditEventKind;
        use usbguard_core::decision::DecisionSource;
        use usbguard_core::thunderbolt::{
            BootAclMode, BoltStatus, EnforceMode, KeyMode, RawThunderboltDevice, RawThunderboltDomain,
            ThunderboltKey, ThunderboltOutcome, ThunderboltPolicy, ThunderboltRule,
        };
        use usbguard_sysfs::mock::MemoryKeyStore;

        use super::*;

        const DOMAIN: &str = "/devices/pci0000:00/0000:00:0d.2/domain0";
        const DOCK: &str = "/devices/pci0000:00/0000:00:0d.2/domain0/0-0/0-1";
        const CHILD: &str = "/devices/pci0000:00/0000:00:0d.2/domain0/0-0/0-1/0-301";
        const DOCK_UUID: &str = "d4030000-0080-7708-2297-b11c0a20b021";
        const CHILD_UUID: &str = "d4030000-0080-7708-2297-b11c0a20b022";

        fn no_bolt() -> BoltStatus {
            BoltStatus::default()
        }
        fn bolt_running() -> BoltStatus {
            BoltStatus {
                running: true,
                ..BoltStatus::default()
            }
        }

        fn actor() -> PeerIdentity {
            PeerIdentity { uid: 0, gid: 0, pid: 1 }
        }

        fn tb_dev(path: &str, uuid: &str, authorized: &str, key: bool) -> RawThunderboltDevice {
            RawThunderboltDevice {
                sysfs_path: path.into(),
                name: path.rsplit('/').next().unwrap().into(),
                authorized: authorized.into(),
                unique_id: uuid.into(),
                vendor: Some("0x108".into()),
                device: Some("0x2031".into()),
                vendor_name: Some("Example Corp".into()),
                device_name: Some("TB4 Dock".into()),
                generation: Some("4".into()),
                boot: Some("0".into()),
                key_attr_present: key,
            }
        }

        fn mock(security: &str, deauth: bool, devices: &[RawThunderboltDevice]) -> MockSysFs {
            let mut m = MockSysFs::new();
            m.tb_domains.push(RawThunderboltDomain {
                sysfs_path: DOMAIN.into(),
                name: "domain0".into(),
                security: security.into(),
                iommu_dma_protection: Some("1".into()),
                deauthorization: Some(if deauth { "1" } else { "0" }.into()),
                boot_acl: None,
            });
            // The host router must never be touched.
            m.tb_devices.insert(
                format!("{DOMAIN}/0-0"),
                tb_dev(&format!("{DOMAIN}/0-0"), "00000000-0000-0000-0000-000000000000", "1", false),
            );
            for d in devices {
                m.tb_devices.insert(d.sysfs_path.clone(), d.clone());
            }
            m
        }

        fn allow(id: &str, uuid: &str, key: KeyMode) -> ThunderboltRule {
            ThunderboltRule {
                id: id.into(),
                action: Action::Allow,
                unique_id: Some(uuid.into()),
                vendor_id: None,
                device_id: None,
                vendor_name: None,
                device_name: None,
                key,
            }
        }

        fn policy(rules: Vec<ThunderboltRule>) -> Policy {
            Policy {
                thunderbolt: ThunderboltPolicy {
                    rules,
                    ..ThunderboltPolicy::default()
                },
                ..Policy::default()
            }
        }

        fn rec(m: MockSysFs, p: Policy) -> Reconciler<MockSysFs> {
            let mut r = Reconciler::new(m, p, actor(), false);
            r.set_bolt_probe(no_bolt);
            r
        }

        fn authorized(r: &Reconciler<MockSysFs>, path: &str) -> String {
            r.backend().tb_devices.get(path).unwrap().authorized.clone()
        }

        fn outcomes(r: &Reconciler<MockSysFs>) -> Vec<(String, ThunderboltOutcome)> {
            r.audit_log()
                .iter()
                .filter_map(|a| match &a.kind {
                    AuditEventKind::ThunderboltEvaluated { sysfs_path, outcome, .. } => {
                        Some((sysfs_path.clone(), *outcome))
                    }
                    _ => None,
                })
                .collect()
        }

        #[test]
        fn user_level_authorizes_allowed_and_blocks_unknown() {
            let m = mock(
                "user",
                false,
                &[tb_dev(DOCK, DOCK_UUID, "0", false), tb_dev(CHILD, CHILD_UUID, "0", false)],
            );
            let mut r = rec(m, policy(vec![allow("dock", DOCK_UUID, KeyMode::Required)]));
            r.reconcile_all(ReconcileMode::Runtime, Instant::now()).unwrap();

            assert_eq!(authorized(&r, DOCK), "1");
            assert_eq!(authorized(&r, CHILD), "0");
            assert_eq!(
                r.backend().tb_writes,
                vec![(DOCK.to_owned(), "authorized".to_owned(), "1".to_owned())],
                "only the allowed device is written; key not touched at user level"
            );
            assert_eq!(
                outcomes(&r),
                vec![
                    (DOCK.to_owned(), ThunderboltOutcome::Authorized),
                    (CHILD.to_owned(), ThunderboltOutcome::Blocked),
                ]
            );
            assert!(r.audit_log().iter().any(|a| matches!(
                &a.kind,
                AuditEventKind::ThunderboltDomainState { not_enforced_reason: None, .. }
            )));
        }

        #[test]
        fn child_waits_for_parent() {
            let m = mock(
                "user",
                false,
                &[tb_dev(DOCK, DOCK_UUID, "0", false), tb_dev(CHILD, CHILD_UUID, "0", false)],
            );
            // Child allowed, parent blocked.
            let mut r = rec(m, policy(vec![allow("child", CHILD_UUID, KeyMode::Required)]));
            r.reconcile_thunderbolt(ReconcileMode::Runtime, Instant::now()).unwrap();
            assert_eq!(authorized(&r, CHILD), "0");
            assert!(r.backend().tb_writes.is_empty());
            assert!(outcomes(&r).contains(&(CHILD.to_owned(), ThunderboltOutcome::ParentNotAuthorized)));

            // Both allowed: parent first, then child, in one pass.
            let m = mock(
                "user",
                false,
                &[tb_dev(DOCK, DOCK_UUID, "0", false), tb_dev(CHILD, CHILD_UUID, "0", false)],
            );
            let mut r = rec(
                m,
                policy(vec![
                    allow("dock", DOCK_UUID, KeyMode::Required),
                    allow("child", CHILD_UUID, KeyMode::Required),
                ]),
            );
            r.reconcile_thunderbolt(ReconcileMode::Runtime, Instant::now()).unwrap();
            let order: Vec<&str> = r.backend().tb_writes.iter().map(|w| w.0.as_str()).collect();
            assert_eq!(order, vec![DOCK, CHILD]);
        }

        #[test]
        fn non_enforceable_domains_and_boltd_and_off_are_never_written() {
            for level in ["none", "dponly", "usbonly", "nopcie", "garbage"] {
                let m = mock(level, true, &[tb_dev(DOCK, DOCK_UUID, "1", false)]);
                // Policy would block (no rules) and deauthorization is supported.
                let mut r = rec(m, Policy::default());
                r.reconcile_thunderbolt(ReconcileMode::Runtime, Instant::now()).unwrap();
                assert!(r.backend().tb_writes.is_empty(), "{level}");
                assert!(outcomes(&r).is_empty(), "{level}");
                assert!(r.audit_log().iter().any(|a| matches!(
                    &a.kind,
                    AuditEventKind::ThunderboltDomainState { not_enforced_reason: Some(_), .. }
                )));
            }

            let m = mock("user", true, &[tb_dev(DOCK, DOCK_UUID, "1", false)]);
            let mut r = rec(m, Policy::default());
            r.set_bolt_probe(bolt_running);
            r.reconcile_thunderbolt(ReconcileMode::Runtime, Instant::now()).unwrap();
            assert!(r.backend().tb_writes.is_empty());
            assert!(r.audit_log().iter().any(|a| matches!(
                &a.kind,
                AuditEventKind::ThunderboltDomainState { not_enforced_reason: Some(reason), .. }
                    if reason.contains("boltd")
            )));

            let m = mock("user", true, &[tb_dev(DOCK, DOCK_UUID, "1", false)]);
            let mut p = Policy::default();
            p.thunderbolt.defaults.enforce = EnforceMode::Off;
            let mut r = rec(m, p);
            r.reconcile_thunderbolt(ReconcileMode::Runtime, Instant::now()).unwrap();
            assert!(r.backend().tb_writes.is_empty());
        }

        #[test]
        fn blocked_authorized_device_is_deauthorized_only_when_supported() {
            let m = mock("user", true, &[tb_dev(DOCK, DOCK_UUID, "1", false)]);
            let mut r = rec(m, Policy::default());
            r.reconcile_thunderbolt(ReconcileMode::Runtime, Instant::now()).unwrap();
            assert_eq!(authorized(&r, DOCK), "0");
            assert_eq!(outcomes(&r), vec![(DOCK.to_owned(), ThunderboltOutcome::Deauthorized)]);

            // Reference machine: deauthorization = 0.
            let m = mock("user", false, &[tb_dev(DOCK, DOCK_UUID, "1", false)]);
            let mut r = rec(m, Policy::default());
            r.reconcile_thunderbolt(ReconcileMode::Runtime, Instant::now()).unwrap();
            assert_eq!(authorized(&r, DOCK), "1");
            assert!(r.backend().tb_writes.is_empty());
            assert_eq!(outcomes(&r), vec![(DOCK.to_owned(), ThunderboltOutcome::RevokeUnsupported)]);
        }

        #[test]
        fn present_device_action_keep_applies_only_at_startup() {
            let m = mock("user", true, &[tb_dev(DOCK, DOCK_UUID, "1", false)]);
            let mut p = Policy::default();
            p.thunderbolt.defaults.present_device_action = PresentAction::Keep;
            let mut r = rec(m, p);
            r.reconcile_thunderbolt(ReconcileMode::InitialEnumeration, Instant::now()).unwrap();
            assert_eq!(authorized(&r, DOCK), "1");
            assert_eq!(outcomes(&r), vec![(DOCK.to_owned(), ThunderboltOutcome::KeptPresent)]);

            r.reconcile_thunderbolt(ReconcileMode::Runtime, Instant::now()).unwrap();
            assert_eq!(authorized(&r, DOCK), "0");
        }

        #[test]
        fn secure_level_key_handling() {
            // key = "required" with no stored key (default store holds none): blocked.
            let m = mock("secure", false, &[tb_dev(DOCK, DOCK_UUID, "0", true)]);
            let mut r = rec(m, policy(vec![allow("dock", DOCK_UUID, KeyMode::Required)]));
            r.reconcile_thunderbolt(ReconcileMode::Runtime, Instant::now()).unwrap();
            assert_eq!(authorized(&r, DOCK), "0");
            assert!(r.backend().tb_writes.is_empty());
            assert_eq!(outcomes(&r), vec![(DOCK.to_owned(), ThunderboltOutcome::KeyMissing)]);

            // key = "none": clear the kernel-held key, then authorize with 1.
            let m = mock("secure", false, &[tb_dev(DOCK, DOCK_UUID, "0", true)]);
            let mut r = rec(m, policy(vec![allow("dock", DOCK_UUID, KeyMode::None)]));
            r.reconcile_thunderbolt(ReconcileMode::Runtime, Instant::now()).unwrap();
            assert_eq!(
                r.backend().tb_writes,
                vec![
                    (DOCK.to_owned(), "key".to_owned(), "\n".to_owned()),
                    (DOCK.to_owned(), "authorized".to_owned(), "1".to_owned()),
                ]
            );
        }

        #[test]
        fn secure_device_authorized_without_key_counts_as_allowed() {
            // Firmware authorized it without a challenge (authorized = 1); deauthorization
            // is supported, but the device must stay (it could be the boot disk).
            for (state, expected) in [
                ("1", ThunderboltOutcome::AuthorizedWithoutKey),
                ("2", ThunderboltOutcome::AlreadyAuthorized),
            ] {
                let m = mock("secure", true, &[tb_dev(DOCK, DOCK_UUID, state, true)]);
                let mut r = rec(m, policy(vec![allow("dock", DOCK_UUID, KeyMode::Required)]));
                r.reconcile_thunderbolt(ReconcileMode::Runtime, Instant::now()).unwrap();
                assert_eq!(authorized(&r, DOCK), state);
                assert!(r.backend().tb_writes.is_empty());
                assert_eq!(outcomes(&r), vec![(DOCK.to_owned(), expected)]);
            }
            // With key = "none" there is no key to miss.
            let m = mock("secure", true, &[tb_dev(DOCK, DOCK_UUID, "1", true)]);
            let mut r = rec(m, policy(vec![allow("dock", DOCK_UUID, KeyMode::None)]));
            r.reconcile_thunderbolt(ReconcileMode::Runtime, Instant::now()).unwrap();
            assert_eq!(outcomes(&r), vec![(DOCK.to_owned(), ThunderboltOutcome::AlreadyAuthorized)]);
        }

        fn secure_rec(devices: &[RawThunderboltDevice], rules: Vec<ThunderboltRule>) -> Reconciler<MockSysFs> {
            let mut r = rec(mock("secure", false, devices), policy(rules));
            r.set_key_store(Box::new(MemoryKeyStore::default()));
            r
        }

        fn hash_of(r: &Reconciler<MockSysFs>, path: &str) -> DeviceHash {
            r.backend().read_thunderbolt_device(path).unwrap().hash
        }

        fn unplug(r: &mut Reconciler<MockSysFs>, path: &str) -> RawThunderboltDevice {
            let raw = r.backend.tb_devices.remove(path).unwrap();
            r.reconcile_thunderbolt(ReconcileMode::Runtime, Instant::now()).unwrap();
            raw
        }

        fn replug(r: &mut Reconciler<MockSysFs>, mut raw: RawThunderboltDevice) {
            raw.authorized = String::from("0");
            r.backend.tb_devices.insert(raw.sysfs_path.clone(), raw);
            r.reconcile_thunderbolt(ReconcileMode::Runtime, Instant::now()).unwrap();
        }

        #[test]
        fn enroll_then_reconnect_verifies_key() {
            let mut r = secure_rec(
                &[tb_dev(DOCK, DOCK_UUID, "0", true)],
                vec![allow("dock", DOCK_UUID, KeyMode::Required)],
            );
            r.reconcile_thunderbolt(ReconcileMode::Runtime, Instant::now()).unwrap();
            assert_eq!(outcomes(&r), vec![(DOCK.to_owned(), ThunderboltOutcome::KeyMissing)]);

            let h = hash_of(&r, DOCK);
            assert_eq!(r.enroll_thunderbolt(actor(), h).unwrap(), DOCK_UUID);
            assert_eq!(authorized(&r, DOCK), "1");
            assert!(r.tb_keys.load(DOCK_UUID).unwrap().is_some());
            assert_eq!(r.backend().tb_device_keys.get(DOCK), r.tb_keys.load(DOCK_UUID).unwrap().as_ref());
            assert!(r
                .audit_log()
                .iter()
                .any(|a| matches!(&a.kind, AuditEventKind::ThunderboltKeyEnrolled { .. })));
            assert_eq!(outcomes(&r).last().unwrap().1, ThunderboltOutcome::KeyEnrolled);

            // Further passes: no new writes, no new records.
            let (n_audit, n_writes) = (r.audit_log().len(), r.backend().tb_writes.len());
            r.reconcile_thunderbolt(ReconcileMode::Runtime, Instant::now()).unwrap();
            assert_eq!((r.audit_log().len(), r.backend().tb_writes.len()), (n_audit, n_writes));

            // Reconnect: challenged with the stored key and authorized with 2.
            let raw = unplug(&mut r, DOCK);
            replug(&mut r, raw);
            assert_eq!(authorized(&r, DOCK), "2");
            assert_eq!(outcomes(&r).last().unwrap().1, ThunderboltOutcome::KeyVerified);
            assert_eq!(r.backend().tb_writes.last().unwrap().2, "2");
        }

        #[test]
        fn cloned_uuid_fails_challenge_once_and_is_never_authorized() {
            let mut r = secure_rec(
                &[tb_dev(DOCK, DOCK_UUID, "0", true)],
                vec![allow("dock", DOCK_UUID, KeyMode::Required)],
            );
            r.enroll_thunderbolt(actor(), hash_of(&r, DOCK)).unwrap();
            let raw = unplug(&mut r, DOCK);

            // A different physical device reporting the same identity: its NVM
            // does not hold the key.
            r.backend.tb_device_keys.remove(DOCK);
            let writes_before = r.backend().tb_writes.len();
            replug(&mut r, raw.clone());
            assert_eq!(authorized(&r, DOCK), "0");
            assert_eq!(outcomes(&r).last().unwrap().1, ThunderboltOutcome::ChallengeFailed);
            let challenge_writes = r.backend().tb_writes.len() - writes_before;
            assert_eq!(challenge_writes, 2, "key + authorized=2, nothing else");
            assert!(r.backend().tb_writes.iter().skip(writes_before).all(|w| w.2 != "1"));

            // Not retried while it stays connected (e.g. on later uevents).
            r.reconcile_thunderbolt(ReconcileMode::Runtime, Instant::now()).unwrap();
            r.reconcile_all(ReconcileMode::Runtime, Instant::now()).unwrap();
            assert_eq!(r.backend().tb_writes.len(), writes_before + challenge_writes);
            assert_eq!(authorized(&r, DOCK), "0");

            // Reconnecting challenges again.
            let raw = unplug(&mut r, DOCK);
            replug(&mut r, raw);
            assert_eq!(r.backend().tb_writes.len(), writes_before + 2 * challenge_writes);
        }

        #[test]
        fn forgotten_key_keeps_device_blocked() {
            let mut r = secure_rec(
                &[tb_dev(DOCK, DOCK_UUID, "0", true)],
                vec![allow("dock", DOCK_UUID, KeyMode::Required)],
            );
            r.enroll_thunderbolt(actor(), hash_of(&r, DOCK)).unwrap();
            let raw = unplug(&mut r, DOCK);
            assert!(r.tb_keys.remove(DOCK_UUID).unwrap());
            replug(&mut r, raw);
            assert_eq!(authorized(&r, DOCK), "0");
            assert_eq!(outcomes(&r).last().unwrap().1, ThunderboltOutcome::KeyMissing);
        }

        #[test]
        fn enrollment_preconditions() {
            let rules = || vec![allow("dock", DOCK_UUID, KeyMode::Required)];

            // Level user: no keys.
            let mut r = rec(mock("user", false, &[tb_dev(DOCK, DOCK_UUID, "0", true)]), policy(rules()));
            r.set_key_store(Box::new(MemoryKeyStore::default()));
            let h = hash_of(&r, DOCK);
            assert!(r.enroll_thunderbolt(actor(), h).is_err());

            // Already authorized.
            let mut r = secure_rec(&[tb_dev(DOCK, DOCK_UUID, "1", true)], rules());
            let h = hash_of(&r, DOCK);
            assert!(r.enroll_thunderbolt(actor(), h).is_err());

            // Policy does not allow it, or allows it without a key.
            let mut r = secure_rec(&[tb_dev(DOCK, DOCK_UUID, "0", true)], vec![]);
            let h = hash_of(&r, DOCK);
            assert!(r.enroll_thunderbolt(actor(), h).is_err());
            let mut r = secure_rec(
                &[tb_dev(DOCK, DOCK_UUID, "0", true)],
                vec![allow("dock", DOCK_UUID, KeyMode::None)],
            );
            let h = hash_of(&r, DOCK);
            assert!(r.enroll_thunderbolt(actor(), h).is_err());

            // No secure connect support.
            let mut r = secure_rec(&[tb_dev(DOCK, DOCK_UUID, "0", false)], rules());
            let h = hash_of(&r, DOCK);
            assert!(r.enroll_thunderbolt(actor(), h).is_err());

            // Parent not authorized.
            let mut r = secure_rec(
                &[tb_dev(DOCK, DOCK_UUID, "0", true), tb_dev(CHILD, CHILD_UUID, "0", true)],
                vec![allow("child", CHILD_UUID, KeyMode::Required)],
            );
            let h = hash_of(&r, CHILD);
            assert!(r.enroll_thunderbolt(actor(), h).is_err());

            // boltd running.
            let mut r = secure_rec(&[tb_dev(DOCK, DOCK_UUID, "0", true)], rules());
            r.set_bolt_probe(bolt_running);
            let h = hash_of(&r, DOCK);
            assert!(r.enroll_thunderbolt(actor(), h).is_err());

            // Default store (not configured): refuses to store.
            let mut r = rec(mock("secure", false, &[tb_dev(DOCK, DOCK_UUID, "0", true)]), policy(rules()));
            let h = hash_of(&r, DOCK);
            assert!(r.enroll_thunderbolt(actor(), h).is_err());

            // None of these wrote anything.
            assert!(r.backend().tb_writes.is_empty());
        }

        #[test]
        fn failed_enrollment_restores_previous_key() {
            let mut r = secure_rec(
                &[tb_dev(DOCK, DOCK_UUID, "0", true)],
                vec![allow("dock", DOCK_UUID, KeyMode::Required)],
            );
            let old = ThunderboltKey::from_bytes([0x5a; 32]);
            r.tb_keys.store(DOCK_UUID, &old).unwrap();
            // The device does not hold `old`, so the pass fails the challenge...
            r.reconcile_thunderbolt(ReconcileMode::Runtime, Instant::now()).unwrap();
            assert_eq!(outcomes(&r).last().unwrap().1, ThunderboltOutcome::ChallengeFailed);

            // ...and a re-enrollment whose device write fails keeps the old key.
            r.backend.tb_fail_writes.insert(DOCK.to_owned());
            assert!(r.enroll_thunderbolt(actor(), hash_of(&r, DOCK)).is_err());
            assert_eq!(r.tb_keys.load(DOCK_UUID).unwrap(), Some(old));
            assert_eq!(authorized(&r, DOCK), "0");

            // Re-enrollment that succeeds replaces the key and clears the failure.
            r.backend.tb_fail_writes.clear();
            r.enroll_thunderbolt(actor(), hash_of(&r, DOCK)).unwrap();
            assert_eq!(authorized(&r, DOCK), "1");
            assert_ne!(r.tb_keys.load(DOCK_UUID).unwrap(), Some(ThunderboltKey::from_bytes([0x5a; 32])));
        }

        #[test]
        fn key_material_never_reaches_audit_or_logs() {
            let mut r = secure_rec(
                &[tb_dev(DOCK, DOCK_UUID, "0", true)],
                vec![allow("dock", DOCK_UUID, KeyMode::Required)],
            );
            r.enroll_thunderbolt(actor(), hash_of(&r, DOCK)).unwrap();
            let raw = unplug(&mut r, DOCK);
            replug(&mut r, raw);
            let hex = r.tb_keys.load(DOCK_UUID).unwrap().unwrap().to_hex();
            for a in r.audit_log() {
                assert!(!a.to_json_line().contains(&hex));
            }
            assert!(r.backend().tb_writes.iter().all(|w| !w.2.contains(&hex)));
        }

        // ------------------------------------------------ phase 4: control plane

        fn policy_dir(tag: &str, base: &str) -> std::path::PathBuf {
            let dir = std::env::temp_dir().join(format!(
                "usbguard-rs-tb-{tag}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            usbguard_sysfs::policy_fs::write_policy_atomic(&dir.join("10-base.toml"), base).unwrap();
            dir
        }

        fn opts() -> PolicyLoadOptions {
            PolicyLoadOptions {
                check_permissions: true,
                require_root_owned: false,
            }
        }

        #[test]
        fn thunderbolt_override_allows_then_expires() {
            let m = mock("user", true, &[tb_dev(DOCK, DOCK_UUID, "0", false)]);
            let mut r = rec(m, Policy::default());
            let t0 = Instant::now();
            r.reconcile_thunderbolt(ReconcileMode::Runtime, t0).unwrap();
            assert_eq!(authorized(&r, DOCK), "0");

            let h = hash_of(&r, DOCK);
            r.set_thunderbolt_override(actor(), h, Action::Allow, Duration::from_secs(60), "desk".into(), t0)
                .unwrap();
            assert_eq!(authorized(&r, DOCK), "1");
            assert!(r.audit_log().iter().any(|a| matches!(
                &a.kind,
                AuditEventKind::ThunderboltEvaluated {
                    source: DecisionSource::TemporaryOverride { .. },
                    outcome: ThunderboltOutcome::Authorized,
                    ..
                }
            )));
            assert!(r
                .audit_log()
                .iter()
                .any(|a| matches!(&a.kind, AuditEventKind::ThunderboltOverrideSet { .. })));

            let listed = r.list_thunderbolt_devices(t0 + Duration::from_secs(10)).unwrap();
            assert_eq!(listed[0].override_action, Some((Action::Allow, 50)));

            // Expiry: deauthorized again (this domain supports it).
            assert!(r.expire_overrides_if_needed(t0 + Duration::from_secs(61)).unwrap());
            assert_eq!(authorized(&r, DOCK), "0");
        }

        #[test]
        fn expired_override_without_deauthorization_lasts_until_unplug() {
            let m = mock("user", false, &[tb_dev(DOCK, DOCK_UUID, "0", false)]);
            let mut r = rec(m, Policy::default());
            let t0 = Instant::now();
            let h = hash_of(&r, DOCK);
            r.set_thunderbolt_override(actor(), h, Action::Allow, Duration::from_secs(5), String::new(), t0)
                .unwrap();
            assert!(r.expire_overrides_if_needed(t0 + Duration::from_secs(6)).unwrap());
            assert_eq!(authorized(&r, DOCK), "1");
            assert_eq!(outcomes(&r).last().unwrap().1, ThunderboltOutcome::RevokeUnsupported);
            assert!(!r.list_thunderbolt_devices(t0).unwrap()[0].revocable);
        }

        #[test]
        fn override_on_secure_domain_never_enrolls() {
            let mut r = secure_rec(&[tb_dev(DOCK, DOCK_UUID, "0", true)], vec![]);
            let h = hash_of(&r, DOCK);
            r.set_thunderbolt_override(actor(), h, Action::Allow, Duration::from_secs(60), String::new(), Instant::now())
                .unwrap();
            assert_eq!(authorized(&r, DOCK), "1");
            assert!(r.tb_keys.load(DOCK_UUID).unwrap().is_none());
            assert!(r.backend().tb_device_keys.is_empty());
            assert_eq!(r.backend().tb_writes.first().unwrap().1, "key", "kernel-held key cleared first");
        }

        #[test]
        fn block_override_deauthorizes_allowed_device() {
            let m = mock("user", true, &[tb_dev(DOCK, DOCK_UUID, "0", false)]);
            let mut r = rec(m, policy(vec![allow("dock", DOCK_UUID, KeyMode::Required)]));
            let t0 = Instant::now();
            r.reconcile_thunderbolt(ReconcileMode::Runtime, t0).unwrap();
            assert_eq!(authorized(&r, DOCK), "1");
            let h = hash_of(&r, DOCK);
            r.set_thunderbolt_override(actor(), h, Action::Block, Duration::from_secs(60), String::new(), t0)
                .unwrap();
            assert_eq!(authorized(&r, DOCK), "0");
        }

        #[test]
        fn override_api_separation() {
            let m = mock("user", false, &[tb_dev(DOCK, DOCK_UUID, "0", false)]);
            let mut r = rec(m, Policy::default());
            let now = Instant::now();
            let h = hash_of(&r, DOCK);
            // The USB API refuses Thunderbolt devices.
            assert!(r
                .set_temporary_override(actor(), h, Action::Allow, Duration::from_secs(60), String::new(), now)
                .is_err());
            // The Thunderbolt API refuses reject and unknown devices.
            assert!(r
                .set_thunderbolt_override(actor(), h, Action::Reject, Duration::from_secs(60), String::new(), now)
                .is_err());
            let unknown = DeviceHash::parse(&format!("sha256:{:064x}", 7)).unwrap();
            assert!(r
                .set_thunderbolt_override(actor(), unknown, Action::Allow, Duration::from_secs(60), String::new(), now)
                .is_err());
            assert!(r.backend().tb_writes.is_empty());
        }

        #[test]
        fn allow_permanently_on_user_domain_writes_rule_and_authorizes() {
            let dir = policy_dir("perm-user", "version = 1\n");
            let m = mock("user", false, &[tb_dev(DOCK, DOCK_UUID, "0", false)]);
            let mut r = rec(m, Policy::default());
            let h = hash_of(&r, DOCK);
            let id = r.allow_thunderbolt_permanently(actor(), h, &dir, opts(), Instant::now()).unwrap();
            assert_eq!(id, "allow-gui-tb-d4030000");
            assert_eq!(authorized(&r, DOCK), "1");
            let rule = r.policy().thunderbolt.rules.first().unwrap().clone();
            assert_eq!(rule.unique_id.as_deref(), Some(DOCK_UUID));
            assert_eq!((rule.vendor_id, rule.device_id), (Some(0x0108), Some(0x2031)));
            let on_disk = std::fs::read_to_string(dir.join(usbguard_sysfs::policy_fs::GUI_DROPIN_FILENAME)).unwrap();
            assert!(on_disk.contains("[[thunderbolt_rules]]") && on_disk.contains(DOCK_UUID));

            // Again: the existing rule already allows it, nothing new is written.
            let again = r.allow_thunderbolt_permanently(actor(), h, &dir, opts(), Instant::now()).unwrap();
            assert_eq!(again, id);
            assert_eq!(r.policy().thunderbolt.rules.len(), 1);

            // A temporary block is replaced by the permanent allow.
            let now = Instant::now();
            r.set_thunderbolt_override(actor(), h, Action::Block, Duration::from_secs(600), String::new(), now)
                .unwrap();
            // This domain cannot deauthorize, so the block cannot take the tunnel away.
            assert!(r.list_thunderbolt_devices(now).unwrap()[0].override_action.is_some());
            r.allow_thunderbolt_permanently(actor(), h, &dir, opts(), now).unwrap();
            assert_eq!(authorized(&r, DOCK), "1");
            assert!(r.list_thunderbolt_devices(now).unwrap()[0].override_action.is_none());
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn allow_permanently_on_secure_domain_enrolls() {
            let dir = policy_dir("perm-secure", "version = 1\n");
            let mut r = secure_rec(&[tb_dev(DOCK, DOCK_UUID, "0", true)], vec![]);
            let h = hash_of(&r, DOCK);
            r.allow_thunderbolt_permanently(actor(), h, &dir, opts(), Instant::now()).unwrap();
            assert_eq!(authorized(&r, DOCK), "1");
            assert!(r.tb_keys.load(DOCK_UUID).unwrap().is_some());
            assert_eq!(r.policy().thunderbolt.rules.first().unwrap().key, KeyMode::Required);

            // Reconnect: challenge passes.
            let raw = unplug(&mut r, DOCK);
            replug(&mut r, raw);
            assert_eq!(authorized(&r, DOCK), "2");

            // After `forget`, the same call enrolls again without adding a rule.
            let raw = unplug(&mut r, DOCK);
            r.tb_keys.remove(DOCK_UUID).unwrap();
            replug(&mut r, raw);
            assert_eq!(authorized(&r, DOCK), "0");
            r.allow_thunderbolt_permanently(actor(), h, &dir, opts(), Instant::now()).unwrap();
            assert_eq!(authorized(&r, DOCK), "1");
            assert_eq!(r.policy().thunderbolt.rules.len(), 1);
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn allow_permanently_without_secure_connect_uses_key_none() {
            let dir = policy_dir("perm-nokey", "version = 1\n");
            let mut r = secure_rec(&[tb_dev(DOCK, DOCK_UUID, "0", false)], vec![]);
            let h = hash_of(&r, DOCK);
            r.allow_thunderbolt_permanently(actor(), h, &dir, opts(), Instant::now()).unwrap();
            assert_eq!(r.policy().thunderbolt.rules.first().unwrap().key, KeyMode::None);
            assert_eq!(authorized(&r, DOCK), "1");
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn listing_covers_unenforced_domains_and_never_holds_keys() {
            let m = mock("none", false, &[tb_dev(DOCK, DOCK_UUID, "1", false)]);
            let r = rec(m, Policy::default());
            let listed = r.list_thunderbolt_devices(Instant::now()).unwrap();
            assert_eq!(listed.len(), 1);
            assert!(listed[0].not_enforced_reason.is_some());
            assert!(listed[0].decision.is_none());
            let json = usbguard_core::varlink::encode_thunderbolt_devices_json(&listed);
            assert!(json.contains("\"enforced\":false"));

            let mut r = secure_rec(
                &[tb_dev(DOCK, DOCK_UUID, "0", true)],
                vec![allow("dock", DOCK_UUID, KeyMode::Required)],
            );
            r.enroll_thunderbolt(actor(), hash_of(&r, DOCK)).unwrap();
            let listed = r.list_thunderbolt_devices(Instant::now()).unwrap();
            assert_eq!(listed[0].key_stored, Some(true));
            let hex = r.tb_keys.load(DOCK_UUID).unwrap().unwrap().to_hex();
            let json = usbguard_core::varlink::encode_thunderbolt_devices_json(&listed);
            assert!(!json.contains(&hex));
            assert!(json.contains("\"key_stored\":true"));
        }

        // ------------------------------------------------ phase 5: boot ACL

        fn with_acl(mut m: MockSysFs, acl: &str) -> MockSysFs {
            m.tb_domains[0].boot_acl = Some(acl.to_owned());
            m
        }

        fn acl_writes(r: &Reconciler<MockSysFs>) -> Vec<String> {
            r.backend()
                .tb_writes
                .iter()
                .filter(|w| w.1 == "boot_acl")
                .map(|w| w.2.clone())
                .collect()
        }

        #[test]
        fn boot_acl_keep_never_writes() {
            let m = with_acl(mock("user", false, &[]), &format!("{DOCK_UUID},,,"));
            let mut r = rec(m, Policy::default());
            r.reconcile_thunderbolt(ReconcileMode::InitialEnumeration, Instant::now()).unwrap();
            assert!(acl_writes(&r).is_empty());
        }

        #[test]
        fn boot_acl_clear_writes_once_on_enforced_domains_only() {
            let mut p = Policy::default();
            p.thunderbolt.defaults.boot_acl = BootAclMode::Clear;

            let m = with_acl(mock("user", false, &[]), &format!("{DOCK_UUID},,,"));
            let mut r = rec(m, p.clone());
            r.reconcile_thunderbolt(ReconcileMode::InitialEnumeration, Instant::now()).unwrap();
            r.reconcile_thunderbolt(ReconcileMode::Runtime, Instant::now()).unwrap();
            assert_eq!(acl_writes(&r), vec![String::from(",,,")], "written once, all 4 slots");
            assert!(r.audit_log().iter().any(|a| matches!(
                &a.kind,
                AuditEventKind::ThunderboltBootAclWritten { entries: 0, dropped: 0, .. }
            )));

            // Not enforced (level none, or boltd running): never written.
            let m = with_acl(mock("none", false, &[]), &format!("{DOCK_UUID},,,"));
            let mut r = rec(m, p.clone());
            r.reconcile_thunderbolt(ReconcileMode::Runtime, Instant::now()).unwrap();
            assert!(acl_writes(&r).is_empty());
            let m = with_acl(mock("user", false, &[]), &format!("{DOCK_UUID},,,"));
            let mut r = rec(m, p);
            r.set_bolt_probe(bolt_running);
            r.reconcile_thunderbolt(ReconcileMode::Runtime, Instant::now()).unwrap();
            assert!(acl_writes(&r).is_empty());
        }

        #[test]
        fn boot_acl_sync_follows_allow_rules() {
            let mut p = policy(vec![allow("dock", DOCK_UUID, KeyMode::Required)]);
            p.thunderbolt.defaults.boot_acl = BootAclMode::Sync;
            let m = with_acl(mock("user", false, &[]), ",");
            let mut r = rec(m, p.clone());
            r.reconcile_thunderbolt(ReconcileMode::Runtime, Instant::now()).unwrap();
            assert_eq!(acl_writes(&r), vec![format!("{DOCK_UUID},")]);
            r.reconcile_thunderbolt(ReconcileMode::Runtime, Instant::now()).unwrap();
            assert_eq!(acl_writes(&r).len(), 1, "already in sync");

            // Policy change: a second allow rule, and a third that does not fit.
            p.thunderbolt.rules.push(allow("child", CHILD_UUID, KeyMode::Required));
            p.thunderbolt
                .rules
                .push(allow("third", "d4030000-0080-7708-2297-b11c0a20b023", KeyMode::Required));
            r.reload_policy(p, actor(), Instant::now()).unwrap();
            assert_eq!(acl_writes(&r).last().unwrap(), &format!("{DOCK_UUID},{CHILD_UUID}"));
            assert!(r.audit_log().iter().any(|a| matches!(
                &a.kind,
                AuditEventKind::ThunderboltBootAclWritten { entries: 2, dropped: 1, .. }
            )));
        }

        #[test]
        fn boot_acl_is_not_rewritten_when_firmware_ignores_it() {
            let mut p = Policy::default();
            p.thunderbolt.defaults.boot_acl = BootAclMode::Clear;
            let m = with_acl(mock("user", false, &[]), &format!("{DOCK_UUID},"));
            let mut r = rec(m, p);
            r.reconcile_thunderbolt(ReconcileMode::Runtime, Instant::now()).unwrap();
            // Firmware "forgets" the write.
            r.backend.tb_domains[0].boot_acl = Some(format!("{DOCK_UUID},"));
            for _ in 0..5 {
                let _ = r.reconcile_thunderbolt(ReconcileMode::Runtime, Instant::now());
            }
            assert_eq!(acl_writes(&r).len(), 1, "written once only");
            assert!(r.audit_log().iter().any(|a| matches!(&a.kind, AuditEventKind::ThunderboltError { .. })));
        }

        #[test]
        fn boltd_probe_is_cached() {
            use std::sync::atomic::{AtomicUsize, Ordering};
            static PROBES: AtomicUsize = AtomicUsize::new(0);
            fn counting() -> BoltStatus {
                PROBES.fetch_add(1, Ordering::SeqCst);
                BoltStatus::default()
            }
            let mut r = rec(mock("user", false, &[tb_dev(DOCK, DOCK_UUID, "0", false)]), Policy::default());
            r.set_bolt_probe(counting);
            let t0 = Instant::now();
            for i in 0..50 {
                r.reconcile_thunderbolt(ReconcileMode::Runtime, t0 + Duration::from_millis(i)).unwrap();
            }
            assert_eq!(PROBES.load(Ordering::SeqCst), 1);
            r.reconcile_thunderbolt(ReconcileMode::Runtime, t0 + Duration::from_secs(3)).unwrap();
            assert_eq!(PROBES.load(Ordering::SeqCst), 2);
        }

        #[test]
        fn boot_acl_write_failure_does_not_stop_the_pass() {
            let mut p = Policy::default();
            p.thunderbolt.defaults.boot_acl = BootAclMode::Clear;
            let mut m = with_acl(mock("user", false, &[tb_dev(DOCK, DOCK_UUID, "0", false)]), &format!("{DOCK_UUID},"));
            m.tb_fail_writes.insert(DOMAIN.to_owned());
            let mut r = rec(m, p);
            assert!(matches!(
                r.reconcile_thunderbolt(ReconcileMode::Runtime, Instant::now()),
                Err(SysFsError::PartialFailure(_))
            ));
            assert!(outcomes(&r).contains(&(DOCK.to_owned(), ThunderboltOutcome::Blocked)));
            assert!(r.audit_log().iter().any(|a| matches!(&a.kind, AuditEventKind::ThunderboltError { .. })));
        }

        #[test]
        fn failed_key_check_cannot_be_overridden_with_a_temporary_allow() {
            let mut r = secure_rec(
                &[tb_dev(DOCK, DOCK_UUID, "0", true)],
                vec![allow("dock", DOCK_UUID, KeyMode::Required)],
            );
            r.tb_keys.store(DOCK_UUID, &ThunderboltKey::from_bytes([0x11; 32])).unwrap();
            r.reconcile_thunderbolt(ReconcileMode::Runtime, Instant::now()).unwrap();
            assert_eq!(outcomes(&r).last().unwrap().1, ThunderboltOutcome::ChallengeFailed);
            let h = hash_of(&r, DOCK);
            let res = r.set_thunderbolt_override(actor(), h, Action::Allow, Duration::from_secs(60), String::new(), Instant::now());
            assert!(res.unwrap_err().contains("key check"));
            assert_eq!(authorized(&r, DOCK), "0");
            // A temporary block is still accepted.
            r.set_thunderbolt_override(actor(), h, Action::Block, Duration::from_secs(60), String::new(), Instant::now())
                .unwrap();
        }

        #[test]
        fn actions_on_an_ambiguous_hash_are_refused() {
            // Same identity on two ports: a device and a copy.
            let other = "/devices/pci0000:00/0000:00:0d.2/domain0/0-0/0-3";
            let dir = policy_dir("ambiguous", "version = 1\n");
            let mut r = secure_rec(
                &[tb_dev(DOCK, DOCK_UUID, "0", true), tb_dev(other, DOCK_UUID, "0", true)],
                vec![allow("dock", DOCK_UUID, KeyMode::Required)],
            );
            let h = hash_of(&r, DOCK);
            assert!(r.set_thunderbolt_override(actor(), h, Action::Allow, Duration::from_secs(60), String::new(), Instant::now()).is_err());
            assert!(r.enroll_thunderbolt(actor(), h).unwrap_err().contains("same identity"));
            assert!(r.allow_thunderbolt_permanently(actor(), h, &dir, opts(), Instant::now()).is_err());
            assert!(r.backend().tb_writes.is_empty());
            assert!(r.tb_keys.load(DOCK_UUID).unwrap().is_none());
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn challenge_errors_are_not_retried_on_every_event() {
            let mut r = secure_rec(
                &[tb_dev(DOCK, DOCK_UUID, "0", true)],
                vec![allow("dock", DOCK_UUID, KeyMode::Required)],
            );
            r.tb_keys.store(DOCK_UUID, &ThunderboltKey::from_bytes([0x11; 32])).unwrap();
            r.backend.tb_fail_writes.insert(DOCK.to_owned());
            assert!(r.reconcile_thunderbolt(ReconcileMode::Runtime, Instant::now()).is_err());
            r.backend.tb_fail_writes.clear();
            r.reconcile_thunderbolt(ReconcileMode::Runtime, Instant::now()).unwrap();
            assert!(r.backend().tb_writes.is_empty(), "not challenged again while connected");
            assert_eq!(authorized(&r, DOCK), "0");
        }

        #[test]
        fn hide_pii_redacts_uuids_in_thunderbolt_errors() {
            assert_eq!(
                super::super::redact_uuids(&format!("/var/lib/x/{DOCK_UUID}.key: corrupt key file")),
                "/var/lib/x/<redacted>.key: corrupt key file"
            );
            assert_eq!(super::super::redact_uuids("no uuid here ü"), "no uuid here ü");
        }

        #[test]
        fn unreadable_device_fails_closed_and_pass_continues() {
            let mut bad = tb_dev(DOCK, "not-a-uuid", "1", false);
            bad.vendor_name = Some("x".into());
            let m = mock("user", true, &[bad, tb_dev(CHILD, CHILD_UUID, "0", false)]);
            let mut r = rec(m, Policy::default());
            let res = r.reconcile_thunderbolt(ReconcileMode::Runtime, Instant::now());
            assert!(matches!(res, Err(SysFsError::PartialFailure(_))));
            assert_eq!(authorized(&r, DOCK), "0", "deauthorized because it cannot be identified");
            assert!(outcomes(&r).contains(&(CHILD.to_owned(), ThunderboltOutcome::Blocked)));
            assert!(r
                .audit_log()
                .iter()
                .any(|a| matches!(&a.kind, AuditEventKind::ThunderboltError { .. })));
        }

        #[test]
        fn write_failure_is_reported_and_pass_continues() {
            let mut m = mock(
                "user",
                false,
                &[tb_dev(DOCK, DOCK_UUID, "0", false), tb_dev(CHILD, CHILD_UUID, "0", false)],
            );
            m.tb_fail_writes.insert(DOCK.to_owned());
            let mut r = rec(
                m,
                policy(vec![
                    allow("dock", DOCK_UUID, KeyMode::Required),
                    allow("child", CHILD_UUID, KeyMode::Required),
                ]),
            );
            assert!(matches!(
                r.reconcile_thunderbolt(ReconcileMode::Runtime, Instant::now()),
                Err(SysFsError::PartialFailure(_))
            ));
            assert_eq!(authorized(&r, DOCK), "0");
            // Parent failed, so the child is not attempted.
            assert!(outcomes(&r).contains(&(CHILD.to_owned(), ThunderboltOutcome::ParentNotAuthorized)));
        }

        #[test]
        fn repeated_passes_audit_only_changes() {
            let m = mock("user", false, &[tb_dev(DOCK, DOCK_UUID, "0", false)]);
            let mut r = rec(m, policy(vec![allow("dock", DOCK_UUID, KeyMode::Required)]));
            r.reconcile_thunderbolt(ReconcileMode::Runtime, Instant::now()).unwrap();
            let n = r.audit_log().len();
            // Second pass sees "already authorized": equivalent, so nothing new.
            r.reconcile_thunderbolt(ReconcileMode::Runtime, Instant::now()).unwrap();
            r.reconcile_thunderbolt(ReconcileMode::Runtime, Instant::now()).unwrap();
            assert_eq!(r.audit_log().len(), n);
            assert_eq!(r.backend().tb_writes.len(), 1);
        }

        #[test]
        fn decision_source_is_recorded() {
            let m = mock("user", false, &[tb_dev(DOCK, DOCK_UUID, "0", false)]);
            let mut r = rec(m, policy(vec![allow("dock", DOCK_UUID, KeyMode::Required)]));
            r.reconcile_thunderbolt(ReconcileMode::Runtime, Instant::now()).unwrap();
            assert!(r.audit_log().iter().any(|a| matches!(
                &a.kind,
                AuditEventKind::ThunderboltEvaluated { source: DecisionSource::MatchedRule { rule_id }, .. }
                    if rule_id == "dock"
            )));
        }

        #[test]
        fn usb_overrides_never_authorize_thunderbolt() {
            let m = mock("user", false, &[tb_dev(DOCK, DOCK_UUID, "0", false)]);
            let mut r = rec(m, Policy::default());
            let hash = r.backend().read_thunderbolt_device(DOCK).unwrap().hash;
            let now = Instant::now();
            // The existing USB override API accepts any hash; it must not reach Thunderbolt.
            let _ = r.set_temporary_override(
                actor(),
                hash,
                Action::Allow,
                Duration::from_secs(60),
                String::from("test"),
                now,
            );
            assert_eq!(authorized(&r, DOCK), "0");
        }
    }
}
