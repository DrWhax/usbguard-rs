//! Thin Linux SysFS + `NETLINK_KOBJECT_UEVENT` boundary, secure policy filesystem
//! loader, native journald audit sink, and in-memory mock backend.

#[cfg(not(target_os = "linux"))]
compile_error!("usbguard-sysfs targets Linux only");

pub mod journald;
pub mod linux;
pub mod mock;
pub mod peer_cred;
pub mod policy_fs;

use std::fmt;

use usbguard_core::decision::DeviceDecision;
use usbguard_core::device::DeviceSnapshot;
use usbguard_core::policy::{ControllerAuthorizedDefault, InterfaceAuthorizedDefault};
use usbguard_core::uevent::KernelUEvent;

/// Events delivered to the daemon's single-threaded reconciliation loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UEventWakeup {
    Device(KernelUEvent),
    /// Netlink `ENOBUFS`: triggers a full `reconcile_all()` against `/sys`.
    Overflow,
    ReloadSignal,
    ShutdownSignal,
    /// Optional Varlink Unix socket has an incoming connection ready.
    VarlinkReady,
    /// Periodic poll timeout for expiring in-memory TTL overrides.
    Tick,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SysFsError {
    NotFound(String),
    Io(String),
    InvalidDevice(String),
    UnsupportedPlatform,
}

impl fmt::Display for SysFsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for SysFsError {}

/// Abstraction over Linux `/sys/bus/usb/devices` so reconciliation and policy
/// enforcement can be tested deterministically on any host OS.
pub trait SysFsBackend {
    /// Lists all currently attached USB device sysfs paths, controllers first.
    fn list_device_paths(&self) -> Result<Vec<String>, SysFsError>;

    /// Reads and validates a USB device snapshot from sysfs.
    fn read_device(&self, sysfs_path: &str) -> Result<DeviceSnapshot, SysFsError>;

    /// Sets `authorized_default` and `interface_authorized_default` on a controller.
    fn set_controller_defaults(
        &mut self,
        sysfs_path: &str,
        device_default: ControllerAuthorizedDefault,
        interface_default: InterfaceAuthorizedDefault,
    ) -> Result<(), SysFsError>;

    /// Applies both device-level (`authorized`/`remove`) and per-interface
    /// (`<dev>:<cfg>.<iface>/authorized`) authorization decisions.
    fn apply_decision(
        &mut self,
        sysfs_path: &str,
        decision: &DeviceDecision,
    ) -> Result<(), SysFsError>;

    /// Fail-closed device removal (`remove = 1`) when descriptor parsing fails.
    fn reject_raw_path(&mut self, sysfs_path: &str) -> Result<(), SysFsError>;
}
