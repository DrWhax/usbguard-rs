//! Thin Linux SysFS + `NETLINK_KOBJECT_UEVENT` boundary, secure policy filesystem
//! loader, native journald audit sink, and in-memory mock backend.

#[cfg(not(target_os = "linux"))]
compile_error!("usbguard-sysfs targets Linux only");

pub mod journald;
pub mod linux;
pub mod mock;
pub mod peer_cred;
pub mod policy_fs;
pub mod tb_keys;
pub mod thunderbolt;

use std::fmt;

/// Linux `open(2)` flag values. These differ between architectures: on x86/x86_64
/// `O_NOFOLLOW` is `0o400000`, but on arm/aarch64/powerpc it is `0o100000` (where
/// `0o400000` means `O_LARGEFILE` / `O_DIRECT`). A hard-coded x86 value silently
/// disables symlink protection on aarch64.
pub mod oflags {
    #[cfg(any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    ))]
    pub const O_NOFOLLOW: i32 = 0o100_000;
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "riscv64", target_arch = "loongarch64", target_arch = "s390x"))]
    pub const O_NOFOLLOW: i32 = 0o400_000;
    #[cfg(not(any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "riscv64",
        target_arch = "loongarch64",
        target_arch = "s390x"
    )))]
    compile_error!("usbguard-sysfs: O_NOFOLLOW value not known for this target architecture");

    /// `O_CLOEXEC` (`0o2000000`) is identical on all architectures listed above.
    pub const O_CLOEXEC: i32 = 0o2_000_000;
}

use usbguard_core::decision::DeviceDecision;
use usbguard_core::device::DeviceSnapshot;
use usbguard_core::policy::{ControllerAuthorizedDefault, InterfaceAuthorizedDefault};
use usbguard_core::thunderbolt::{ChallengeResult, ThunderboltDevice, ThunderboltDomain, ThunderboltKey};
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
    /// A full reconciliation pass completed, but some devices failed and were
    /// handled fail-closed (deauthorized or removed). The pass itself did not abort.
    PartialFailure(String),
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

    /// Fail-closed deauthorization (`authorized = 0`) of a device that could not be
    /// read or parsed. Used where removing the device would be too disruptive
    /// (initial enumeration) but leaving it authorized would be a bypass.
    fn block_raw_path(&mut self, sysfs_path: &str) -> Result<(), SysFsError>;
}

/// Read access to `/sys/bus/thunderbolt`. A host without Thunderbolt (no bus
/// directory) has no domains and no devices; that is not an error.
pub trait ThunderboltBackend {
    /// Lists every Thunderbolt / USB4 domain.
    fn list_thunderbolt_domains(&self) -> Result<Vec<ThunderboltDomain>, SysFsError>;

    /// Lists Thunderbolt device sysfs paths, excluding host routers and XDomain
    /// links, ordered by domain, then parents before children.
    fn list_thunderbolt_device_paths(&self) -> Result<Vec<String>, SysFsError>;

    /// Reads and validates one Thunderbolt device. Never reads the `key` attribute.
    fn read_thunderbolt_device(&self, sysfs_path: &str) -> Result<ThunderboltDevice, SysFsError>;

    /// Writes `authorized = 1`, which creates the device's PCIe tunnels.
    ///
    /// With `clear_key`, first clears any key the kernel holds for the device
    /// (`key = "\n"`, only when the `key` attribute exists), so that on a `secure`
    /// domain the device is authorized without storing a key in it.
    fn authorize_thunderbolt(&mut self, sysfs_path: &str, clear_key: bool) -> Result<(), SysFsError>;

    /// Writes `authorized = 0` when the device is currently authorized; otherwise
    /// writes nothing. Callers must check that the domain supports deauthorization.
    fn deauthorize_thunderbolt(&mut self, sysfs_path: &str) -> Result<(), SysFsError>;

    /// Secure connect: writes `key`, then `authorized = 2`, so the kernel challenges
    /// the device with the key. A wrong answer is `Ok(ChallengeResult::Rejected)`;
    /// other failures are errors.
    fn challenge_thunderbolt(
        &mut self,
        sysfs_path: &str,
        key: &ThunderboltKey,
    ) -> Result<ChallengeResult, SysFsError>;

    /// Secure-connect enrollment: writes `key`, then `authorized = 1`, so the
    /// device stores the key in its NVM and gets PCIe tunnels.
    fn enroll_thunderbolt(&mut self, sysfs_path: &str, key: &ThunderboltKey) -> Result<(), SysFsError>;

    /// Writes a domain's firmware `boot_acl`. `value` must hold exactly one
    /// comma-separated entry per slot (see `render_boot_acl`).
    fn write_thunderbolt_boot_acl(&mut self, domain_path: &str, value: &str) -> Result<(), SysFsError>;
}
