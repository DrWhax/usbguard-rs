//! Immutable device and interface snapshots read from SysFS.

use crate::hash::{DeviceHash, compute_device_hash};
use crate::usb::{UsbDeviceId, UsbInterfaceClass, UsbParseError, parse_descriptors};

/// Physical port connection type reported by Linux sysfs `port/connect_type`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectType {
    Hotplug,
    Hardwired,
    NotUsed,
    Unknown,
}

impl ConnectType {
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw.trim() {
            "hotplug" => Self::Hotplug,
            "hardwired" => Self::Hardwired,
            "not used" => Self::NotUsed,
            _ => Self::Unknown,
        }
    }
}

/// Snapshot of a single USB interface exposed by a device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceSnapshot {
    pub interface_number: u8,
    pub alternate_setting: u8,
    pub class: UsbInterfaceClass,
    pub authorized: bool,
}

/// Immutable snapshot of a USB device constructed from sysfs attributes + raw descriptors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceSnapshot {
    pub sysfs_path: String,
    pub port: String,
    pub device_id: UsbDeviceId,
    pub name: String,
    pub serial: String,
    pub connect_type: ConnectType,
    pub hash: DeviceHash,
    pub parent_hash: DeviceHash,
    pub authorized: bool,
    pub is_controller: bool,
    pub interfaces: Vec<InterfaceSnapshot>,
}

/// Raw attributes read from sysfs before descriptor validation and hashing.
#[derive(Debug, Clone)]
pub struct RawSysFsDeviceData {
    pub sysfs_path: String,
    pub port: String,
    pub name: String,
    pub serial: String,
    pub connect_type: String,
    pub parent_hash: DeviceHash,
    pub authorized: bool,
    pub raw_descriptors: Vec<u8>,
}

impl DeviceSnapshot {
    /// Parses descriptors, verifies controller status, and computes the v1 device hash.
    pub fn from_raw(raw: RawSysFsDeviceData) -> Result<Self, UsbParseError> {
        let parsed = parse_descriptors(&raw.raw_descriptors)?;

        let is_controller = raw.port.starts_with("usb")
            && parsed.interfaces.len() == 1
            && parsed
                .interfaces
                .first()
                .is_some_and(|i| i.class.is_hub());

        let hash = compute_device_hash(
            &raw.name,
            parsed.device_id,
            &raw.serial,
            &raw.raw_descriptors,
            is_controller,
        );

        let interfaces = parsed
            .interfaces
            .into_iter()
            .map(|i| InterfaceSnapshot {
                interface_number: i.interface_number,
                alternate_setting: i.alternate_setting,
                class: i.class,
                authorized: raw.authorized,
            })
            .collect();

        Ok(Self {
            sysfs_path: raw.sysfs_path,
            port: raw.port,
            device_id: parsed.device_id,
            name: raw.name,
            serial: raw.serial,
            connect_type: ConnectType::parse(&raw.connect_type),
            hash,
            parent_hash: raw.parent_hash,
            authorized: raw.authorized,
            is_controller,
            interfaces,
        })
    }

    #[must_use]
    pub fn interface_classes(&self) -> Vec<UsbInterfaceClass> {
        self.interfaces.iter().map(|i| i.class).collect()
    }
}
