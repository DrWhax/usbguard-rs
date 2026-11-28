//! Single-threaded, level-triggered USB device reconciler.
//!
//! `/sys/bus/usb/devices` is the single source of truth. UEvents act purely as
//! wakeup hints, and `reconcile_all()` self-heals after startup or `ENOBUFS`.

use std::path::Path;
use std::time::Instant;

use usbguard_core::audit::{AuditRecord, PeerIdentity};
use usbguard_core::decision::{decide, decide_present};
use usbguard_core::device::DeviceSnapshot;
use usbguard_core::hash::DeviceHash;
use usbguard_core::policy::{Policy, PolicyRule};
use usbguard_sysfs::policy_fs::{PolicyLoadOptions, append_permanent_rule};
use usbguard_sysfs::{SysFsBackend, SysFsError};

use crate::overrides::TempOverrides;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconcileMode {
    InitialEnumeration,
    Runtime,
}

pub struct Reconciler<B: SysFsBackend> {
    backend: B,
    policy: Policy,
    overrides: TempOverrides,
    daemon_identity: PeerIdentity,
    hide_pii: bool,
    audit_log: Vec<AuditRecord>,
}

impl<B: SysFsBackend> Reconciler<B> {
    #[must_use]
    pub fn new(backend: B, policy: Policy, daemon_identity: PeerIdentity, hide_pii: bool) -> Self {
        Self {
            backend,
            policy,
            overrides: TempOverrides::new(),
            daemon_identity,
            hide_pii,
            audit_log: Vec::new(),
        }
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

    #[must_use]
    pub fn audit_log(&self) -> &[AuditRecord] {
        &self.audit_log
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
        self.overrides.insert(hash, action, reason, ttl, now);
        self.audit_log.push(AuditRecord {
            actor,
            kind: usbguard_core::audit::AuditEventKind::TemporaryOverrideSet {
                hash: hash.to_string(),
                action,
                ttl_secs: ttl.as_secs(),
            },
        });
        self.reconcile_all(ReconcileMode::Runtime, now)
    }

    /// Atomically replaces the active policy (e.g. on `SIGHUP` reload) and audits the event.
    pub fn reload_policy(&mut self, new_policy: Policy, actor: PeerIdentity, now: Instant) -> Result<(), SysFsError> {
        let rule_count = new_policy.rules.len();
        self.policy = new_policy;
        self.audit_log.push(AuditRecord {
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
        self.reload_policy(new_policy, actor, now)
            .map_err(|e| e.to_string())?;
        Ok(assigned_id)
    }

    /// Scans all attached USB devices from sysfs and converges them to the policy.
    /// Safe to call at startup and after any netlink `ENOBUFS` overflow.
    pub fn reconcile_all(&mut self, mode: ReconcileMode, now: Instant) -> Result<(), SysFsError> {
        let _ = self.overrides.prune_expired(now);
        let paths = self.backend.list_device_paths()?;
        for path in paths {
            self.reconcile_device(&path, mode, now)?;
        }
        Ok(())
    }

    /// Zero-I/O check called by periodic timers: reconciles ONLY if at least one
    /// temporary override actually expired since the last check.
    pub fn expire_overrides_if_needed(&mut self, now: Instant) -> Result<bool, SysFsError> {
        if self.overrides.is_empty() {
            return Ok(false);
        }
        if self.overrides.prune_expired(now) {
            self.reconcile_all(ReconcileMode::Runtime, now)?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Reconciles a single sysfs device path. Fails closed (`reject_raw_path`) if
    /// reading/parsing descriptors fails on a runtime insertion.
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
                if mode == ReconcileMode::Runtime {
                    let _ = self.backend.reject_raw_path(sysfs_path);
                }
                return Err(err);
            }
        };

        if device.is_controller {
            self.backend.set_controller_defaults(
                sysfs_path,
                self.policy.defaults.controller_authorized_default,
                self.policy.defaults.interface_authorized_default,
            )?;
        }

        let decision = if device.is_controller {
            match self.overrides.get_active(&device.hash, now) {
                Some(ov) => decide(&self.policy, &device, Some(&ov)),
                None => decide_present(&self.policy, &device),
            }
        } else {
            match mode {
                ReconcileMode::InitialEnumeration => decide_present(&self.policy, &device),
                ReconcileMode::Runtime => {
                    let ov = self.overrides.get_active(&device.hash, now);
                    decide(&self.policy, &device, ov.as_ref())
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
        self.audit_log.push(AuditRecord::device_evaluated(
            self.daemon_identity,
            &device,
            &decision,
            self.hide_pii,
        ));
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::time::Duration;

    use usbguard_core::device::RawSysFsDeviceData;
    use usbguard_core::hash::compute_parent_path_hash;
    use usbguard_core::policy::{Action, InterfaceMatcher, Policy, PolicyRule};
    use usbguard_core::usb::{DeviceIdPattern, InterfacePattern};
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

        reconciler.overrides_mut().insert(
            snap.hash,
            Action::Allow,
            "one-off admin approval".into(),
            Duration::from_secs(60),
            t0,
        );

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
    }
}
