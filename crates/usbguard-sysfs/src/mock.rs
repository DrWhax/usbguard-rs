#![forbid(unsafe_code)]

//! Deterministic in-memory `SysFsBackend` for unit testing and replay.

use std::collections::BTreeMap;

use usbguard_core::decision::DeviceDecision;
use usbguard_core::device::{DeviceSnapshot, RawSysFsDeviceData};
use usbguard_core::policy::{Action, ControllerAuthorizedDefault, InterfaceAuthorizedDefault};
use usbguard_core::thunderbolt::{
    ChallengeResult, RawThunderboltDevice, TB_KEY_LEN, ThunderboltKey, RawThunderboltDomain, ThunderboltDevice, ThunderboltDomain, parse_device_name,
    route_depth,
};

use crate::tb_keys::ThunderboltKeyStore;
use crate::{SysFsBackend, SysFsError, ThunderboltBackend};

#[derive(Debug, Clone)]
pub struct MockDeviceEntry {
    pub raw: RawSysFsDeviceData,
    pub interface_auth: BTreeMap<u8, bool>,
    pub removed: bool,
    pub controller_device_default: Option<ControllerAuthorizedDefault>,
    pub controller_interface_default: Option<InterfaceAuthorizedDefault>,
}

#[derive(Debug, Default)]
pub struct MockSysFs {
    pub devices: BTreeMap<String, MockDeviceEntry>,
    pub tb_domains: Vec<RawThunderboltDomain>,
    /// Keyed by sysfs path. Host routers may be inserted; they are never listed.
    pub tb_devices: BTreeMap<String, RawThunderboltDevice>,
    /// Every Thunderbolt attribute write, in order: `(sysfs_path, attribute, value)`.
    pub tb_writes: Vec<(String, String, String)>,
    /// Writes to these paths fail with `SysFsError::Io`.
    pub tb_fail_writes: std::collections::BTreeSet<String>,
    /// Keys stored in each device's NVM (by sysfs path), as enrollment leaves them.
    /// A challenge passes only when the written key equals the stored one.
    pub tb_device_keys: BTreeMap<String, ThunderboltKey>,
}

impl MockSysFs {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_device(&mut self, raw: RawSysFsDeviceData) {
        let path = raw.sysfs_path.clone();
        self.devices.insert(
            path,
            MockDeviceEntry {
                raw,
                interface_auth: BTreeMap::new(),
                removed: false,
                controller_device_default: None,
                controller_interface_default: None,
            },
        );
    }
}

impl SysFsBackend for MockSysFs {
    fn list_device_paths(&self) -> Result<Vec<String>, SysFsError> {
        let mut paths: Vec<String> = self
            .devices
            .iter()
            .filter(|(_, e)| !e.removed)
            .map(|(p, _)| p.clone())
            .collect();
        // Controllers ("usb*") first, then sorted by path length/lexicographically.
        paths.sort_by(|a, b| {
            let a_ctrl = a.rsplit('/').next().is_some_and(|n| n.starts_with("usb"));
            let b_ctrl = b.rsplit('/').next().is_some_and(|n| n.starts_with("usb"));
            b_ctrl
                .cmp(&a_ctrl)
                .then_with(|| a.len().cmp(&b.len()))
                .then_with(|| a.cmp(b))
        });
        Ok(paths)
    }

    fn read_device(&self, sysfs_path: &str) -> Result<DeviceSnapshot, SysFsError> {
        let entry = self
            .devices
            .get(sysfs_path)
            .filter(|e| !e.removed)
            .ok_or_else(|| SysFsError::NotFound(sysfs_path.to_owned()))?;
        DeviceSnapshot::from_raw(entry.raw.clone())
            .map_err(|e| SysFsError::InvalidDevice(e.to_string()))
    }

    fn set_controller_defaults(
        &mut self,
        sysfs_path: &str,
        device_default: ControllerAuthorizedDefault,
        interface_default: InterfaceAuthorizedDefault,
    ) -> Result<(), SysFsError> {
        let entry = self
            .devices
            .get_mut(sysfs_path)
            .ok_or_else(|| SysFsError::NotFound(sysfs_path.to_owned()))?;
        entry.controller_device_default = Some(device_default);
        entry.controller_interface_default = Some(interface_default);
        Ok(())
    }

    fn apply_decision(
        &mut self,
        sysfs_path: &str,
        decision: &DeviceDecision,
    ) -> Result<(), SysFsError> {
        let entry = self
            .devices
            .get_mut(sysfs_path)
            .ok_or_else(|| SysFsError::NotFound(sysfs_path.to_owned()))?;

        match decision.action {
            Action::Allow => {
                entry.raw.authorized = true;
                for iface in &decision.interface_decisions {
                    entry
                        .interface_auth
                        .insert(iface.interface_number, iface.authorized);
                }
            }
            Action::Block => {
                entry.raw.authorized = false;
                for iface in &decision.interface_decisions {
                    entry.interface_auth.insert(iface.interface_number, false);
                }
            }
            Action::Reject => {
                entry.raw.authorized = false;
                entry.removed = true;
            }
        }
        Ok(())
    }

    fn reject_raw_path(&mut self, sysfs_path: &str) -> Result<(), SysFsError> {
        let entry = self
            .devices
            .get_mut(sysfs_path)
            .ok_or_else(|| SysFsError::NotFound(sysfs_path.to_owned()))?;
        entry.raw.authorized = false;
        entry.removed = true;
        Ok(())
    }

    fn block_raw_path(&mut self, sysfs_path: &str) -> Result<(), SysFsError> {
        let entry = self
            .devices
            .get_mut(sysfs_path)
            .ok_or_else(|| SysFsError::NotFound(sysfs_path.to_owned()))?;
        entry.raw.authorized = false;
        Ok(())
    }
}

impl ThunderboltBackend for MockSysFs {
    fn list_thunderbolt_domains(&self) -> Result<Vec<ThunderboltDomain>, SysFsError> {
        let mut out = self
            .tb_domains
            .iter()
            .cloned()
            .map(ThunderboltDomain::from_raw)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| SysFsError::InvalidDevice(e.to_string()))?;
        out.sort_by_key(|d| d.index);
        Ok(out)
    }

    fn list_thunderbolt_device_paths(&self) -> Result<Vec<String>, SysFsError> {
        let mut keyed: Vec<_> = self
            .tb_devices
            .iter()
            .filter_map(|(path, raw)| {
                let (domain, route) = parse_device_name(&raw.name).unwrap_or((u32::MAX, u64::MAX));
                (route != 0).then(|| ((domain, route_depth(route), route), path.clone()))
            })
            .collect();
        keyed.sort();
        Ok(keyed.into_iter().map(|(_, p)| p).collect())
    }

    fn read_thunderbolt_device(&self, sysfs_path: &str) -> Result<ThunderboltDevice, SysFsError> {
        let raw = self
            .tb_devices
            .get(sysfs_path)
            .ok_or_else(|| SysFsError::NotFound(sysfs_path.to_owned()))?;
        ThunderboltDevice::from_raw(raw.clone())
            .map_err(|e| SysFsError::InvalidDevice(format!("{sysfs_path}: {e}")))
    }

    fn authorize_thunderbolt(&mut self, sysfs_path: &str, clear_key: bool) -> Result<(), SysFsError> {
        self.check_tb_writable(sysfs_path)?;
        let raw = self
            .tb_devices
            .get_mut(sysfs_path)
            .ok_or_else(|| SysFsError::NotFound(sysfs_path.to_owned()))?;
        if clear_key && raw.key_attr_present {
            self.tb_writes
                .push((sysfs_path.to_owned(), "key".into(), "\n".into()));
        }
        raw.authorized = String::from("1");
        self.tb_writes
            .push((sysfs_path.to_owned(), "authorized".into(), "1".into()));
        Ok(())
    }

    fn deauthorize_thunderbolt(&mut self, sysfs_path: &str) -> Result<(), SysFsError> {
        self.check_tb_writable(sysfs_path)?;
        let raw = self
            .tb_devices
            .get_mut(sysfs_path)
            .ok_or_else(|| SysFsError::NotFound(sysfs_path.to_owned()))?;
        if raw.authorized.trim() == "0" {
            return Ok(());
        }
        raw.authorized = String::from("0");
        self.tb_writes
            .push((sysfs_path.to_owned(), "authorized".into(), "0".into()));
        Ok(())
    }

    fn challenge_thunderbolt(
        &mut self,
        sysfs_path: &str,
        key: &ThunderboltKey,
    ) -> Result<ChallengeResult, SysFsError> {
        self.check_tb_writable(sysfs_path)?;
        let has_key_attr = self
            .tb_devices
            .get(sysfs_path)
            .ok_or_else(|| SysFsError::NotFound(sysfs_path.to_owned()))?
            .key_attr_present;
        if !has_key_attr {
            return Err(SysFsError::InvalidDevice(format!("{sysfs_path}: no key attribute")));
        }
        self.log_key_write(sysfs_path);
        self.tb_writes
            .push((sysfs_path.to_owned(), "authorized".into(), "2".into()));
        if self.tb_device_keys.get(sysfs_path) != Some(key) {
            return Ok(ChallengeResult::Rejected);
        }
        if let Some(raw) = self.tb_devices.get_mut(sysfs_path) {
            raw.authorized = String::from("2");
        }
        Ok(ChallengeResult::Accepted)
    }

    fn write_thunderbolt_boot_acl(&mut self, domain_path: &str, value: &str) -> Result<(), SysFsError> {
        if self.tb_fail_writes.contains(domain_path) {
            return Err(SysFsError::Io(format!("{domain_path}: injected write failure")));
        }
        let domain = self
            .tb_domains
            .iter_mut()
            .find(|d| d.sysfs_path == domain_path)
            .ok_or_else(|| SysFsError::NotFound(domain_path.to_owned()))?;
        if domain.boot_acl.is_none() {
            return Err(SysFsError::InvalidDevice(format!("{domain_path}: no boot_acl attribute")));
        }
        domain.boot_acl = Some(value.to_owned());
        self.tb_writes
            .push((domain_path.to_owned(), "boot_acl".into(), value.to_owned()));
        Ok(())
    }

    fn enroll_thunderbolt(&mut self, sysfs_path: &str, key: &ThunderboltKey) -> Result<(), SysFsError> {
        self.check_tb_writable(sysfs_path)?;
        let raw = self
            .tb_devices
            .get_mut(sysfs_path)
            .ok_or_else(|| SysFsError::NotFound(sysfs_path.to_owned()))?;
        if !raw.key_attr_present {
            return Err(SysFsError::InvalidDevice(format!("{sysfs_path}: no key attribute")));
        }
        raw.authorized = String::from("1");
        self.tb_device_keys.insert(sysfs_path.to_owned(), key.clone());
        self.log_key_write(sysfs_path);
        self.tb_writes
            .push((sysfs_path.to_owned(), "authorized".into(), "1".into()));
        Ok(())
    }
}

/// In-memory key store with deterministic keys, for tests.
#[derive(Debug, Default)]
pub struct MemoryKeyStore {
    pub keys: BTreeMap<String, ThunderboltKey>,
    /// `store` fails when set.
    pub fail_store: bool,
    counter: u8,
}

impl ThunderboltKeyStore for MemoryKeyStore {
    fn load(&self, unique_id: &str) -> Result<Option<ThunderboltKey>, SysFsError> {
        Ok(self.keys.get(&unique_id.to_ascii_lowercase()).cloned())
    }
    fn store(&mut self, unique_id: &str, key: &ThunderboltKey) -> Result<(), SysFsError> {
        if self.fail_store {
            return Err(SysFsError::Io(String::from("injected key store failure")));
        }
        self.keys.insert(unique_id.to_ascii_lowercase(), key.clone());
        Ok(())
    }
    fn remove(&mut self, unique_id: &str) -> Result<bool, SysFsError> {
        Ok(self.keys.remove(&unique_id.to_ascii_lowercase()).is_some())
    }
    fn generate(&mut self) -> Result<ThunderboltKey, SysFsError> {
        self.counter = self.counter.wrapping_add(1);
        Ok(ThunderboltKey::from_bytes([self.counter; TB_KEY_LEN]))
    }
}

impl MockSysFs {
    /// Key material is never logged: key writes are recorded as `"<key>"`.
    fn log_key_write(&mut self, sysfs_path: &str) {
        self.tb_writes
            .push((sysfs_path.to_owned(), "key".into(), "<key>".into()));
    }

    fn check_tb_writable(&self, sysfs_path: &str) -> Result<(), SysFsError> {
        if self.tb_fail_writes.contains(sysfs_path) {
            return Err(SysFsError::Io(format!("{sysfs_path}: injected write failure")));
        }
        let name = sysfs_path.rsplit('/').next().unwrap_or_default();
        match parse_device_name(name) {
            Some((_, route)) if route != 0 => Ok(()),
            _ => Err(SysFsError::InvalidDevice(format!("{sysfs_path}: not a Thunderbolt device"))),
        }
    }
}
