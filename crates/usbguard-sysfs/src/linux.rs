//! Linux SysFS (`O_NOFOLLOW | O_CLOEXEC`) and hardened `NETLINK_KOBJECT_UEVENT` backend.
//!
//! Security properties implemented directly against Linux kernel ABIs:
//! - Sysfs paths canonicalized and verified to stay strictly under `<sysfs_root>/`.
//! - Single trailing `\n` stripped from sysfs string attributes (no `\r\t\b` over-trimming).
//! - Per-interface authorization: configures `authorized_default` and
//!   `interface_authorized_default` on controllers and writes `<dev>:<cfg>.<iface>/authorized`.
//! - `NETLINK_KOBJECT_UEVENT` bound to `nl_groups = 1, nl_pid = 0`, `SO_PASSCRED = 1`,
//!   `SO_RCVBUFFORCE` / `SO_RCVBUF` (`c_int`), verifying BOTH `SCM_CREDENTIALS`
//!   (`pid == 0 && uid == 0 && gid == 0`) AND `peer.nl_pid == 0 && peer.nl_groups == 1`.
//! - Explicit `UEventWakeup::Overflow` on `ENOBUFS` so the reconciler self-heals via `reconcile_all()`.
//! - Single-threaded `poll()` loop over `netlink_fd` + `signalfd` (`SIGHUP`/`SIGTERM`/`SIGINT`).

use std::cell::Cell;
use std::ffi::c_int;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use usbguard_core::decision::DeviceDecision;
use usbguard_core::device::{DeviceSnapshot, RawSysFsDeviceData};
use usbguard_core::hash::{DeviceHash, compute_parent_path_hash};
use usbguard_core::policy::{Action, ControllerAuthorizedDefault, InterfaceAuthorizedDefault};
use usbguard_core::uevent::{parse_netlink_uevent, parse_sysfs_uevent_file, validate_devpath};

use crate::{SysFsBackend, SysFsError, UEventWakeup};

use crate::oflags::{O_CLOEXEC, O_NOFOLLOW};

const AF_NETLINK: c_int = 16;
const SOCK_DGRAM: c_int = 2;
const SOCK_NONBLOCK: c_int = 0x800;
const SOCK_CLOEXEC: c_int = 0x80000;
const NETLINK_KOBJECT_UEVENT: c_int = 15;

const SOL_SOCKET: c_int = 1;
const SO_RCVBUF: c_int = 8;
const SO_PASSCRED: c_int = 16;
const SO_ATTACH_FILTER: c_int = 26;
const SO_RCVBUFFORCE: c_int = 33;
const SCM_CREDENTIALS: c_int = 2;
const MSG_CTRUNC: c_int = 0x08;
const MSG_TRUNC: c_int = 0x20;
const MSG_DONTWAIT: c_int = 0x40;
const MAX_DESCRIPTOR_BYTES: usize = 65_536;
/// Maximum number of ignored/interrupted netlink datagrams drained per call before
/// yielding back to the single-threaded event loop so timers, signals, and IPC cannot
/// be starved by a uevent storm.
const MAX_DRAIN_PER_CALL: usize = 64;
const TICK_INTERVAL: Duration = Duration::from_secs(2);

#[repr(C)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

const EAGAIN: c_int = 11;
const ENOBUFS: c_int = 105;
const EINTR: c_int = 4;
const POLLIN: i16 = 0x0001;

const SIGHUP: c_int = 1;
const SIGINT: c_int = 2;
const SIGTERM: c_int = 15;
const SIG_BLOCK: c_int = 0;
const SFD_NONBLOCK: c_int = 0x800;
const SFD_CLOEXEC: c_int = 0x80000;

#[repr(C)]
struct SockAddrNl {
    nl_family: u16,
    nl_pad: u16,
    nl_pid: u32,
    nl_groups: u32,
}

#[repr(C)]
struct IoVec {
    iov_base: *mut u8,
    iov_len: usize,
}

#[repr(C)]
struct MsgHdr {
    msg_name: *mut core::ffi::c_void,
    msg_namelen: u32,
    msg_iov: *mut IoVec,
    msg_iovlen: usize,
    msg_control: *mut core::ffi::c_void,
    msg_controllen: usize,
    msg_flags: c_int,
}

#[repr(C)]
struct CMsgHdr {
    cmsg_len: usize,
    cmsg_level: c_int,
    cmsg_type: c_int,
}

#[repr(C)]
struct UCred {
    pid: i32,
    uid: u32,
    gid: u32,
}

#[repr(C)]
struct PollFd {
    fd: RawFd,
    events: i16,
    revents: i16,
}

#[repr(C)]
struct SigSet {
    val: [u64; 16],
}

#[repr(C)]
struct SignalfdSiginfo {
    ssi_signo: u32,
    _pad: [u8; 124],
}

unsafe extern "C" {
    fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    fn bind(fd: c_int, addr: *const core::ffi::c_void, len: u32) -> c_int;
    fn setsockopt(
        fd: c_int,
        level: c_int,
        optname: c_int,
        optval: *const core::ffi::c_void,
        optlen: u32,
    ) -> c_int;
    fn recvmsg(fd: c_int, msg: *mut MsgHdr, flags: c_int) -> isize;
    fn poll(fds: *mut PollFd, nfds: usize, timeout: c_int) -> c_int;
    fn sigemptyset(set: *mut SigSet) -> c_int;
    fn sigaddset(set: *mut SigSet, signum: c_int) -> c_int;
    fn sigprocmask(how: c_int, set: *const SigSet, oldset: *mut SigSet) -> c_int;
    fn signalfd(fd: c_int, mask: *const SigSet, flags: c_int) -> c_int;
    fn read(fd: c_int, buf: *mut core::ffi::c_void, count: usize) -> isize;
}

/// Real Linux `/sys` backend with strict path-root validation and per-interface authorization.
#[derive(Debug)]
pub struct LinuxSysFs {
    pub(crate) sysfs_root: PathBuf,
}

impl LinuxSysFs {
    #[must_use]
    pub fn new(sysfs_root: impl Into<PathBuf>) -> Self {
        Self {
            sysfs_root: sysfs_root.into(),
        }
    }

    pub(crate) fn resolve_device_dir(&self, sysfs_path: &str) -> Result<PathBuf, SysFsError> {
        validate_devpath(sysfs_path).map_err(|e| SysFsError::InvalidDevice(e.to_string()))?;
        let rel = sysfs_path.trim_start_matches('/');
        let joined = self.sysfs_root.join(rel);
        let canonical = fs::canonicalize(&joined).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                SysFsError::NotFound(sysfs_path.to_owned())
            } else {
                SysFsError::Io(format!("{}: {e}", joined.display()))
            }
        })?;
        let root_canon = fs::canonicalize(&self.sysfs_root)
            .map_err(|e| SysFsError::Io(format!("{}: {e}", self.sysfs_root.display())))?;
        if !canonical.starts_with(&root_canon) {
            return Err(SysFsError::InvalidDevice(format!(
                "path escaped sysfs root: {}",
                canonical.display()
            )));
        }
        Ok(canonical)
    }

    pub(crate) fn read_attr_string(dir: &Path, name: &str, optional: bool) -> Result<String, SysFsError> {
        let p = dir.join(name);
        let mut f = match OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW | O_CLOEXEC)
            .open(&p)
        {
            Ok(f) => f,
            Err(e) if optional && e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(String::new());
            }
            Err(e) => return Err(Self::map_io_error(&p, &e)),
        };
        let mut buf = Vec::new();
        Read::by_ref(&mut f)
            .take(4096)
            .read_to_end(&mut buf)
            .map_err(|e| Self::map_io_error(&p, &e))?;
        // Lossy UTF-8 ensures invalid surrogates cannot panic downstream consumers.
        let s = String::from_utf8_lossy(&buf);
        // Strip ONLY the single sysfs trailing '\n' (preserves other control bytes in hash).
        Ok(s.strip_suffix('\n').unwrap_or(&s).to_owned())
    }

    fn read_attr_bytes(dir: &Path, name: &str) -> Result<Vec<u8>, SysFsError> {
        let p = dir.join(name);
        let mut f = OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW | O_CLOEXEC)
            .open(&p)
            .map_err(|e| Self::map_io_error(&p, &e))?;
        let mut buf = Vec::new();
        // Read up to MAX_DESCRIPTOR_BYTES + 1 so oversized descriptors fail closed
        // instead of silently truncating interfaces past the 64 KiB boundary.
        let limit = u64::try_from(MAX_DESCRIPTOR_BYTES.saturating_add(1)).unwrap_or(u64::MAX);
        Read::by_ref(&mut f)
            .take(limit)
            .read_to_end(&mut buf)
            .map_err(|e| Self::map_io_error(&p, &e))?;
        if buf.len() > MAX_DESCRIPTOR_BYTES {
            return Err(SysFsError::InvalidDevice(format!(
                "{}: descriptor stream exceeds {MAX_DESCRIPTOR_BYTES} byte safety limit",
                p.display()
            )));
        }
        Ok(buf)
    }

    pub(crate) fn write_attr(dir: &Path, name: &str, value: &str) -> Result<(), SysFsError> {
        let p = dir.join(name);
        let mut f = OpenOptions::new()
            .write(true)
            .custom_flags(O_NOFOLLOW | O_CLOEXEC)
            .open(&p)
            .map_err(|e| Self::map_io_error(&p, &e))?;
        f.write_all(value.as_bytes())
            .map_err(|e| Self::map_io_error(&p, &e))
    }

    /// Maps "device vanished" errors (`ENOENT`, `ENODEV`) to `NotFound` so a device
    /// unplugged mid-reconciliation is treated as gone rather than as a hard failure.
    fn map_io_error(p: &Path, e: &std::io::Error) -> SysFsError {
        const ENODEV: i32 = 19;
        if e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(ENODEV) {
            SysFsError::NotFound(p.display().to_string())
        } else {
            SysFsError::Io(format!("{}: {e}", p.display()))
        }
    }

    /// Reads `(bInterfaceNumber, authorized)` for every interface directory of the
    /// active configuration. An interface whose `authorized` attribute is missing or
    /// unreadable is reported as deauthorized.
    fn read_interface_authorization(dev_dir: &Path) -> Vec<(u8, bool)> {
        let mut out = Vec::new();
        let Ok(entries) = fs::read_dir(dev_dir) else {
            return out;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let num_str = Self::read_attr_string(&p, "bInterfaceNumber", true).unwrap_or_default();
            let Ok(iface_num) = u8::from_str_radix(num_str.trim(), 16) else {
                continue;
            };
            let auth = Self::read_attr_string(&p, "authorized", true).unwrap_or_default() == "1";
            out.push((iface_num, auth));
        }
        out
    }

    fn compute_parent_hash(&self, dev_dir: &Path) -> Result<DeviceHash, SysFsError> {
        let Some(parent_dir) = dev_dir.parent() else {
            return Err(SysFsError::InvalidDevice(String::from(
                "sysfs device has no parent directory",
            )));
        };
        let parent_uevent = Self::read_attr_string(parent_dir, "uevent", true)?;
        let attrs = parse_sysfs_uevent_file(&parent_uevent).unwrap_or_default();
        if attrs.get("DEVTYPE").map(String::as_str) == Some("usb_device") {
            let root_canon = fs::canonicalize(&self.sysfs_root)
                .map_err(|e| SysFsError::Io(e.to_string()))?;
            if let Ok(rel) = parent_dir.strip_prefix(&root_canon) {
                let parent_path = format!("/{}", rel.display());
                if let Ok(parent_snap) = self.read_device(&parent_path) {
                    return Ok(parent_snap.hash);
                }
            }
        }
        Ok(compute_parent_path_hash(&parent_dir.display().to_string()))
    }
}

impl SysFsBackend for LinuxSysFs {
    fn list_device_paths(&self) -> Result<Vec<String>, SysFsError> {
        let bus_dir = self.sysfs_root.join("bus/usb/devices");
        let root_canon = fs::canonicalize(&self.sysfs_root)
            .map_err(|e| SysFsError::Io(format!("{}: {e}", self.sysfs_root.display())))?;
        let entries = fs::read_dir(&bus_dir)
            .map_err(|e| SysFsError::Io(format!("{}: {e}", bus_dir.display())))?;

        let mut paths = Vec::new();
        for entry in entries.flatten() {
            let Ok(canon) = fs::canonicalize(entry.path()) else {
                continue;
            };
            if !canon.starts_with(&root_canon) {
                continue;
            }
            let uevent_txt = Self::read_attr_string(&canon, "uevent", true).unwrap_or_default();
            let attrs = parse_sysfs_uevent_file(&uevent_txt).unwrap_or_default();
            if attrs.get("DEVTYPE").map(String::as_str) != Some("usb_device") {
                continue;
            }
            if let Ok(rel) = canon.strip_prefix(&root_canon) {
                paths.push(format!("/{}", rel.display()));
            }
        }

        // Controllers ("usb*") first, then parent-before-child by path length.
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
        let dir = self.resolve_device_dir(sysfs_path)?;
        let port = dir
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| SysFsError::InvalidDevice(sysfs_path.to_owned()))?
            .to_owned();

        let name = Self::read_attr_string(&dir, "product", true)?;
        let serial = Self::read_attr_string(&dir, "serial", true)?;
        let connect_type = if port.starts_with("usb") {
            String::new()
        } else {
            Self::read_attr_string(&dir, "port/connect_type", true)?
        };
        let authorized = Self::read_attr_string(&dir, "authorized", false)? == "1";
        let raw_descriptors = Self::read_attr_bytes(&dir, "descriptors")?;
        let parent_hash = self.compute_parent_hash(&dir)?;

        let mut snapshot = DeviceSnapshot::from_raw(RawSysFsDeviceData {
            sysfs_path: sysfs_path.to_owned(),
            port,
            name,
            serial,
            connect_type,
            parent_hash,
            authorized,
            raw_descriptors,
        })
        .map_err(|e| SysFsError::InvalidDevice(e.to_string()))?;

        // Record each interface's real `authorized` state (not just the device-level
        // flag), so `present_device_action = "keep"` preserves interfaces that an
        // earlier daemon instance deauthorized. Interface numbers with no sysfs
        // directory (inactive configurations) keep the device-level value; they are
        // never written by `apply_decision`.
        let live = Self::read_interface_authorization(&dir);
        for iface in &mut snapshot.interfaces {
            if let Some(&(_, iface_auth)) =
                live.iter().find(|(num, _)| *num == iface.interface_number)
            {
                iface.authorized = snapshot.authorized && iface_auth;
            }
        }
        Ok(snapshot)
    }

    fn set_controller_defaults(
        &mut self,
        sysfs_path: &str,
        device_default: ControllerAuthorizedDefault,
        interface_default: InterfaceAuthorizedDefault,
    ) -> Result<(), SysFsError> {
        let dir = self.resolve_device_dir(sysfs_path)?;

        match device_default {
            ControllerAuthorizedDefault::Keep => {}
            ControllerAuthorizedDefault::None => Self::write_attr(&dir, "authorized_default", "0")?,
            ControllerAuthorizedDefault::Internal => {
                if Self::write_attr(&dir, "authorized_default", "2").is_err()
                    || Self::read_attr_string(&dir, "authorized_default", true).unwrap_or_default()
                        != "2"
                {
                    // Fail closed if kernel lacks authorized_default=2 support.
                    Self::write_attr(&dir, "authorized_default", "0")?;
                }
            }
        }

        let iface_val = match interface_default {
            InterfaceAuthorizedDefault::None => "0",
            InterfaceAuthorizedDefault::All => "1",
        };
        // Best-effort on older kernels lacking interface_authorized_default; ignore ENOENT only.
        if dir.join("interface_authorized_default").exists() {
            Self::write_attr(&dir, "interface_authorized_default", iface_val)?;
        }
        Ok(())
    }

    fn apply_decision(
        &mut self,
        sysfs_path: &str,
        decision: &DeviceDecision,
    ) -> Result<(), SysFsError> {
        let dir = self.resolve_device_dir(sysfs_path)?;
        match decision.action {
            Action::Reject => Self::write_attr(&dir, "remove", "1"),
            Action::Block => Self::write_attr(&dir, "authorized", "0"),
            Action::Allow => {
                Self::write_attr(&dir, "authorized", "1")?;
                // Apply per-interface authorization when interface subdirectories exist.
                if let Ok(entries) = fs::read_dir(&dir) {
                    for entry in entries.flatten() {
                        let p = entry.path();
                        let num_str =
                            Self::read_attr_string(&p, "bInterfaceNumber", true).unwrap_or_default();
                        let Ok(iface_num) = u8::from_str_radix(num_str.trim(), 16) else {
                            continue;
                        };
                        // Fail closed: an interface is authorized only when the decision
                        // explicitly allows it. Interfaces with no decision entry (or any
                        // denying entry for the same number) are deauthorized.
                        let authorized = decision.interface_authorized(iface_num);
                        let val = if authorized { "1" } else { "0" };
                        if p.join("authorized").exists() {
                            Self::write_attr(&p, "authorized", val)?;
                        }
                    }
                }
                Ok(())
            }
        }
    }

    fn reject_raw_path(&mut self, sysfs_path: &str) -> Result<(), SysFsError> {
        let dir = self.resolve_device_dir(sysfs_path)?;
        Self::write_attr(&dir, "remove", "1")
    }

    fn block_raw_path(&mut self, sysfs_path: &str) -> Result<(), SysFsError> {
        let dir = self.resolve_device_dir(sysfs_path)?;
        Self::write_attr(&dir, "authorized", "0")
    }
}

/// Internal result of a bounded non-blocking netlink drain attempt.
#[derive(Debug, PartialEq, Eq)]
enum RecvOutcome {
    /// A verified kernel USB device event (or `Overflow`) was received.
    Event(UEventWakeup),
    /// The socket returned `EAGAIN` (queue drained; safe to `clear_ready()` on `EPOLLET`).
    WouldBlock,
    /// Reached the per-call drain budget without observing `EAGAIN`; callers using
    /// edge-triggered `AsyncFd` MUST NOT call `clear_ready()`.
    Yield,
}

/// Standalone hardened `NETLINK_KOBJECT_UEVENT` socket usable from both sync `poll()`
/// and Tokio `AsyncFd` in desktop mode.
pub struct LinuxUEventSocket {
    fd: OwnedFd,
}

impl LinuxUEventSocket {
    pub fn open() -> Result<Self, SysFsError> {
        Ok(Self {
            fd: open_uevent_socket()?,
        })
    }

    /// Non-blocking receive of the next verified kernel USB device uevent (or `Overflow`).
    ///
    /// Drains up to `MAX_DRAIN_PER_CALL` ignored datagrams per call so a sustained burst
    /// of non-USB events cannot starve single-threaded callers. For edge-triggered async
    /// I/O, use [`AsyncLinuxUEventSocket`] which preserves readiness across bounded yields.
    pub fn try_recv(&self) -> Result<Option<UEventWakeup>, SysFsError> {
        match self.try_recv_bounded()? {
            RecvOutcome::Event(ev) => Ok(Some(ev)),
            RecvOutcome::WouldBlock | RecvOutcome::Yield => Ok(None),
        }
    }

    fn try_recv_bounded(&self) -> Result<RecvOutcome, SysFsError> {
        recv_verified_uevent_bounded(self.fd.as_raw_fd(), MAX_DRAIN_PER_CALL)
    }
}

impl AsFd for LinuxUEventSocket {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl AsRawFd for LinuxUEventSocket {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

/// Safe Tokio `AsyncFd` wrapper around [`LinuxUEventSocket`].
///
/// Encapsulates Tokio 1.54+'s `unsafe fn AsyncFd::register_with_interest` right next to the
/// `OwnedFd` owner so `usbguard-daemon` stays `#![forbid(unsafe_code)]`.
#[cfg(feature = "async-uevent")]
pub struct AsyncLinuxUEventSocket {
    inner: tokio::io::unix::AsyncFd<LinuxUEventSocket>,
}

#[cfg(feature = "async-uevent")]
impl AsyncLinuxUEventSocket {
    /// Opens a hardened netlink uevent socket and registers it with Tokio for read readiness.
    pub fn open() -> Result<Self, SysFsError> {
        let sock = LinuxUEventSocket::open()?;
        // SAFETY: `sock` owns an immutable `OwnedFd` created by `socket()` that remains open
        // and returns the exact same file descriptor for the entire lifetime of `AsyncFd`.
        let inner = unsafe {
            tokio::io::unix::AsyncFd::register_with_interest(sock, tokio::io::Interest::READABLE)
        }
        .map_err(|e| SysFsError::Io(e.to_string()))?;
        Ok(Self { inner })
    }

    /// Awaits the next verified kernel USB uevent (or `Overflow` on `ENOBUFS`).
    ///
    /// Clears edge-triggered (`EPOLLET`) readiness ONLY on `EAGAIN` (`RecvOutcome::WouldBlock`).
    /// On bounded batch yields (`RecvOutcome::Yield`), readiness is preserved and the task
    /// yields cooperatively so TTL override expiration, signals, and IPC cannot be starved.
    pub async fn next_wakeup(&self) -> Result<UEventWakeup, SysFsError> {
        loop {
            let mut guard = self
                .inner
                .readable()
                .await
                .map_err(|e| SysFsError::Io(e.to_string()))?;
            match guard.get_inner().try_recv_bounded() {
                Ok(RecvOutcome::Event(ev)) => return Ok(ev),
                Ok(RecvOutcome::WouldBlock) => guard.clear_ready(),
                Ok(RecvOutcome::Yield) => {
                    drop(guard);
                    tokio::task::yield_now().await;
                }
                Err(e) => {
                    // Never clear EPOLLET readiness on error because EAGAIN was not observed.
                    drop(guard);
                    return Err(e);
                }
            }
        }
    }
}

/// Hardened Linux `NETLINK_KOBJECT_UEVENT` + `signalfd` (+ optional Varlink FD) event monitor.
pub struct LinuxEventLoop {
    uevent_sock: LinuxUEventSocket,
    signal_fd: OwnedFd,
    varlink_fd: Option<RawFd>,
    next_tick: Cell<Instant>,
}

impl LinuxEventLoop {
    /// Opens `NETLINK_KOBJECT_UEVENT` (`nl_groups = 1, nl_pid = 0`, `SO_PASSCRED`, `SO_ATTACH_FILTER`,
    /// `SO_RCVBUF`) and blocks `SIGHUP`/`SIGINT`/`SIGTERM` into a `signalfd`.
    pub fn new(varlink_fd: Option<RawFd>) -> Result<Self, SysFsError> {
        let uevent_sock = LinuxUEventSocket::open()?;
        let signal_fd = open_signalfd()?;
        let now = Instant::now();
        Ok(Self {
            uevent_sock,
            signal_fd,
            varlink_fd,
            next_tick: Cell::new(now.checked_add(TICK_INTERVAL).unwrap_or(now)),
        })
    }

    /// Blocks in `poll()` (with a monotonic 2s deadline for TTL override expiry) until a verified
    /// kernel USB uevent, `ENOBUFS` overflow, Varlink connection, signal, or tick arrives.
    pub fn next_wakeup(&self) -> Result<UEventWakeup, SysFsError> {
        loop {
            let now = Instant::now();
            let deadline = self.next_tick.get();
            if now >= deadline {
                self.next_tick
                    .set(now.checked_add(TICK_INTERVAL).unwrap_or(now));
                return Ok(UEventWakeup::Tick);
            }
            let remaining_ms = deadline
                .saturating_duration_since(now)
                .as_millis()
                .clamp(1, i32::MAX as u128) as c_int;

            let mut fds = [
                PollFd {
                    fd: self.signal_fd.as_raw_fd(),
                    events: POLLIN,
                    revents: 0,
                },
                PollFd {
                    fd: self.uevent_sock.as_raw_fd(),
                    events: POLLIN,
                    revents: 0,
                },
                PollFd {
                    fd: self.varlink_fd.unwrap_or(-1),
                    events: POLLIN,
                    revents: 0,
                },
            ];
            let nfds = if self.varlink_fd.is_some() { 3 } else { 2 };

            // SAFETY: `fds` has at least `nfds` valid `PollFd` entries.
            let rc = unsafe { poll(fds.as_mut_ptr(), nfds, remaining_ms) };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(EINTR) {
                    continue;
                }
                return Err(SysFsError::Io(format!("poll failed: {err}")));
            }
            if rc == 0 {
                let tick_now = Instant::now();
                self.next_tick
                    .set(tick_now.checked_add(TICK_INTERVAL).unwrap_or(tick_now));
                return Ok(UEventWakeup::Tick);
            }

            if (fds[0].revents & POLLIN) != 0
                && let Some(sig) = read_signal(self.signal_fd.as_raw_fd())?
            {
                return Ok(sig);
            }

            if (fds[1].revents & POLLIN) != 0
                && let RecvOutcome::Event(ev) = self.uevent_sock.try_recv_bounded()?
            {
                return Ok(ev);
            }

            if nfds == 3 && (fds[2].revents & POLLIN) != 0 {
                return Ok(UEventWakeup::VarlinkReady);
            }
        }
    }
}

/// Sends `READY=1` to systemd if `NOTIFY_SOCKET` is set (`Type=notify`).
pub fn sd_notify_ready() {
    let Ok(addr) = std::env::var("NOTIFY_SOCKET") else {
        return;
    };
    if let Ok(sock) = UnixDatagram::unbound() {
        let _ = sock.send_to(b"READY=1", addr);
    }
}

/// Attaches an in-kernel classic BPF filter to reject tiny (< 16 bytes), `"libudev"`-prefixed,
/// or non-ASCII-lowercase datagrams before they consume netlink receive queue space.
fn attach_uevent_bpf(fd: RawFd) -> Result<(), SysFsError> {
    // Classic BPF opcodes (Linux <linux/filter.h>):
    const BPF_LD_W_LEN: u16 = 0x80; // BPF_LD | BPF_W | BPF_LEN
    const BPF_LD_W_ABS: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
    const BPF_LD_B_ABS: u16 = 0x30; // BPF_LD | BPF_B | BPF_ABS
    const BPF_JMP_JEQ_K: u16 = 0x15;
    const BPF_JMP_JGE_K: u16 = 0x35;
    const BPF_JMP_JGT_K: u16 = 0x25;
    const BPF_RET_K: u16 = 0x06;

    // Program:
    // 0: A = skb->len
    // 1: if A >= 16 goto 2 else drop (6)
    // 2: A = word[0..4] (big-endian)
    // 3: if A == "libu" (0x6c696275) drop (6) else goto 4
    // 4: A = byte[0]
    // 5: if A >= 'a' (0x61) goto 6 else drop (8)
    // 6: if A >  'z' (0x7a) drop (8) else accept (7)
    // 7: return 0xFFFF (accept up to 65535 bytes)
    // 8: return 0 (drop)
    let filter = [
        SockFilter { code: BPF_LD_W_LEN, jt: 0, jf: 0, k: 0 },
        SockFilter { code: BPF_JMP_JGE_K, jt: 0, jf: 6, k: 16 },
        SockFilter { code: BPF_LD_W_ABS, jt: 0, jf: 0, k: 0 },
        SockFilter { code: BPF_JMP_JEQ_K, jt: 4, jf: 0, k: 0x6c69_6275 },
        SockFilter { code: BPF_LD_B_ABS, jt: 0, jf: 0, k: 0 },
        SockFilter { code: BPF_JMP_JGE_K, jt: 0, jf: 2, k: 0x61 },
        SockFilter { code: BPF_JMP_JGT_K, jt: 1, jf: 0, k: 0x7a },
        SockFilter { code: BPF_RET_K, jt: 0, jf: 0, k: 0x0000_FFFF },
        SockFilter { code: BPF_RET_K, jt: 0, jf: 0, k: 0 },
    ];
    let prog = SockFprog {
        len: filter.len() as u16,
        filter: filter.as_ptr(),
    };

    // SAFETY: `prog` references valid static-layout `filter` array for the `setsockopt` call.
    let rc = unsafe {
        setsockopt(
            fd,
            SOL_SOCKET,
            SO_ATTACH_FILTER,
            (&raw const prog).cast(),
            size_of::<SockFprog>() as u32,
        )
    };
    if rc != 0 {
        return Err(SysFsError::Io(format!(
            "setsockopt(SO_ATTACH_FILTER) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

fn open_uevent_socket() -> Result<OwnedFd, SysFsError> {
    // SAFETY: Standard Linux netlink socket creation and setsockopt/bind calls.
    unsafe {
        let fd = socket(
            AF_NETLINK,
            SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
            NETLINK_KOBJECT_UEVENT,
        );
        if fd < 0 {
            return Err(SysFsError::Io(format!(
                "socket(AF_NETLINK) failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let owned = OwnedFd::from_raw_fd(fd);

        let one: c_int = 1;
        if setsockopt(
            owned.as_raw_fd(),
            SOL_SOCKET,
            SO_PASSCRED,
            (&raw const one).cast(),
            size_of::<c_int>() as u32,
        ) != 0
        {
            return Err(SysFsError::Io(format!(
                "setsockopt(SO_PASSCRED) failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        // Attach classic BPF pre-filter before binding to multicast group 1.
        attach_uevent_bpf(owned.as_raw_fd())?;

        // Pass `c_int` (fixing C++ Finding 16 big-endian `size_t` bug); try SO_RCVBUFFORCE first.
        let rcvbuf: c_int = 1024 * 1024;
        if setsockopt(
            owned.as_raw_fd(),
            SOL_SOCKET,
            SO_RCVBUFFORCE,
            (&raw const rcvbuf).cast(),
            size_of::<c_int>() as u32,
        ) != 0
        {
            let _ = setsockopt(
                owned.as_raw_fd(),
                SOL_SOCKET,
                SO_RCVBUF,
                (&raw const rcvbuf).cast(),
                size_of::<c_int>() as u32,
            );
        }

        // Bind to kernel uevent multicast group 1 ONLY (`nl_groups = 1`) and kernel-assigned `nl_pid = 0`.
        let sa = SockAddrNl {
            nl_family: AF_NETLINK as u16,
            nl_pad: 0,
            nl_pid: 0,
            nl_groups: 1,
        };
        if bind(
            owned.as_raw_fd(),
            (&raw const sa).cast(),
            size_of::<SockAddrNl>() as u32,
        ) != 0
        {
            return Err(SysFsError::Io(format!(
                "bind(AF_NETLINK) failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        Ok(owned)
    }
}

fn open_signalfd() -> Result<OwnedFd, SysFsError> {
    // SAFETY: Blocks SIGHUP/SIGINT/SIGTERM for this thread and binds them to a signalfd.
    unsafe {
        let mut mask = SigSet { val: [0; 16] };
        sigemptyset(&raw mut mask);
        sigaddset(&raw mut mask, SIGHUP);
        sigaddset(&raw mut mask, SIGINT);
        sigaddset(&raw mut mask, SIGTERM);
        if sigprocmask(SIG_BLOCK, &raw const mask, core::ptr::null_mut()) != 0 {
            return Err(SysFsError::Io(format!(
                "sigprocmask failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let fd = signalfd(-1, &raw const mask, SFD_NONBLOCK | SFD_CLOEXEC);
        if fd < 0 {
            return Err(SysFsError::Io(format!(
                "signalfd failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

fn read_signal(fd: RawFd) -> Result<Option<UEventWakeup>, SysFsError> {
    let mut info = SignalfdSiginfo {
        ssi_signo: 0,
        _pad: [0; 124],
    };
    // SAFETY: `info` has the exact 128-byte Linux `signalfd_siginfo` layout.
    let rc = unsafe {
        read(
            fd,
            (&raw mut info).cast(),
            size_of::<SignalfdSiginfo>(),
        )
    };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(EAGAIN) {
            return Ok(None);
        }
        return Err(SysFsError::Io(format!("signalfd read failed: {err}")));
    }
    match info.ssi_signo as c_int {
        SIGHUP => Ok(Some(UEventWakeup::ReloadSignal)),
        SIGINT | SIGTERM => Ok(Some(UEventWakeup::ShutdownSignal)),
        _ => Ok(None),
    }
}

/// UEvents that wake the reconciler: USB devices, and Thunderbolt devices and
/// domains. Thunderbolt XDomain links and services are ignored.
fn is_wakeup_uevent(subsystem: &str, devtype: Option<&str>) -> bool {
    matches!(
        (subsystem, devtype),
        ("usb", Some("usb_device")) | ("thunderbolt", Some("thunderbolt_device" | "thunderbolt_domain"))
    )
}

/// Drains up to `max_ignored` filtered/non-USB/interrupted datagrams until either a verified
/// wakeup event (see [`is_wakeup_uevent`]) or `Overflow` is found, the kernel socket
/// returns `EAGAIN` (`RecvOutcome::WouldBlock`), or the per-call budget is reached
/// (`RecvOutcome::Yield`). Returning `WouldBlock` strictly on `EAGAIN` guarantees that
/// edge-triggered `AsyncFd::clear_ready()` can never strand subsequent USB events queued behind
/// `hid`/`input`/`usb_interface` uevents, while capping iterations prevents single-threaded
/// event-loop starvation during a uevent storm.
fn recv_verified_uevent_bounded(
    fd: RawFd,
    max_ignored: usize,
) -> Result<RecvOutcome, SysFsError> {
    let mut payload = [0u8; 8192];
    // Aligned control buffer large enough for CMsgHdr + UCred.
    let mut cmsg_buf = [0usize; 16];
    let mut ignored: usize = 0;

    while ignored < max_ignored {
        let mut peer = SockAddrNl {
            nl_family: 0,
            nl_pad: 0,
            nl_pid: u32::MAX,
            nl_groups: 0,
        };
        // Clear control buffer each iteration so stale credentials from a previous
        // datagram cannot persist in stack memory.
        cmsg_buf.fill(0);
        let mut iov = IoVec {
            iov_base: payload.as_mut_ptr(),
            iov_len: payload.len(),
        };
        let mut hdr = MsgHdr {
            msg_name: (&raw mut peer).cast(),
            msg_namelen: size_of::<SockAddrNl>() as u32,
            msg_iov: &raw mut iov,
            msg_iovlen: 1,
            msg_control: cmsg_buf.as_mut_ptr().cast(),
            msg_controllen: size_of_val(&cmsg_buf),
            msg_flags: 0,
        };

        // SAFETY: All pointers in `hdr` reference valid stack buffers for the duration of `recvmsg`.
        let rc = unsafe { recvmsg(fd, &raw mut hdr, MSG_DONTWAIT) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(EAGAIN) => return Ok(RecvOutcome::WouldBlock),
                Some(ENOBUFS) => return Ok(RecvOutcome::Event(UEventWakeup::Overflow)),
                Some(EINTR) => {
                    ignored = ignored.saturating_add(1);
                    continue;
                }
                _ => return Err(SysFsError::Io(format!("recvmsg failed: {err}"))),
            }
        }

        // Defense-in-depth #1: require complete AF_NETLINK kernel multicast origin
        // (`nl_pid == 0 && nl_groups == 1`).
        if hdr.msg_namelen < size_of::<SockAddrNl>() as u32
            || peer.nl_family != AF_NETLINK as u16
            || peer.nl_pid != 0
            || peer.nl_groups != 1
        {
            ignored = ignored.saturating_add(1);
            continue;
        }

        // If payload or control metadata was truncated, trigger full sysfs reconciliation.
        if (hdr.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) != 0 {
            return Ok(RecvOutcome::Event(UEventWakeup::Overflow));
        }

        // Defense-in-depth #2: walk CMSG headers and require `SCM_CREDENTIALS` with
        // `pid == 0 && uid == 0 && gid == 0`.
        let cmsg_hdr_size = size_of::<CMsgHdr>();
        let ucred_size = size_of::<UCred>();
        let align = size_of::<usize>();
        let cmsg_total = hdr.msg_controllen.min(size_of_val(&cmsg_buf));
        let mut offset = 0usize;
        let mut kernel_cred_ok = false;
        while offset.saturating_add(cmsg_hdr_size) <= cmsg_total {
            // SAFETY: `cmsg_buf` is `usize`-aligned and `offset` is `align`-aligned and in bounds.
            let ch = unsafe {
                core::ptr::read_unaligned(cmsg_buf.as_ptr().cast::<u8>().add(offset).cast::<CMsgHdr>())
            };
            if ch.cmsg_len < cmsg_hdr_size || offset.saturating_add(ch.cmsg_len) > cmsg_total {
                break;
            }
            if ch.cmsg_level == SOL_SOCKET
                && ch.cmsg_type == SCM_CREDENTIALS
                && ch.cmsg_len >= cmsg_hdr_size.saturating_add(ucred_size)
            {
                // SAFETY: Bounds verified above (`offset + cmsg_hdr_size + ucred_size <= cmsg_total`).
                let cred = unsafe {
                    let data_ptr = cmsg_buf
                        .as_ptr()
                        .cast::<u8>()
                        .add(offset.saturating_add(cmsg_hdr_size));
                    core::ptr::read_unaligned(data_ptr.cast::<UCred>())
                };
                if cred.pid == 0 && cred.uid == 0 && cred.gid == 0 {
                    kernel_cred_ok = true;
                    break;
                }
            }
            let step = ch
                .cmsg_len
                .saturating_add(align.saturating_sub(1))
                & !align.saturating_sub(1);
            if step == 0 {
                break;
            }
            offset = offset.saturating_add(step);
        }
        if !kernel_cred_ok {
            ignored = ignored.saturating_add(1);
            continue;
        }

        let len = usize::try_from(rc).unwrap_or(0);
        let Some(bytes) = payload.get(..len) else {
            ignored = ignored.saturating_add(1);
            continue;
        };
        if let Ok(ev) = parse_netlink_uevent(bytes)
            && is_wakeup_uevent(&ev.subsystem, ev.devtype.as_deref())
        {
            return Ok(RecvOutcome::Event(UEventWakeup::Device(ev)));
        }
        ignored = ignored.saturating_add(1);
    }

    Ok(RecvOutcome::Yield)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    #[test]
    fn wakeup_filter_accepts_usb_and_thunderbolt_devices_only() {
        assert!(super::is_wakeup_uevent("usb", Some("usb_device")));
        assert!(super::is_wakeup_uevent("thunderbolt", Some("thunderbolt_device")));
        assert!(super::is_wakeup_uevent("thunderbolt", Some("thunderbolt_domain")));
        assert!(!super::is_wakeup_uevent("thunderbolt", Some("thunderbolt_xdomain")));
        assert!(!super::is_wakeup_uevent("thunderbolt", Some("thunderbolt_service")));
        assert!(!super::is_wakeup_uevent("thunderbolt", None));
        assert!(!super::is_wakeup_uevent("usb", Some("usb_interface")));
        assert!(!super::is_wakeup_uevent("hid", None));
    }

    use super::*;

    #[test]
    fn opens_netlink_uevent_socket_with_bpf_filter_and_passcred() {
        let sock = LinuxUEventSocket::open().unwrap();
        // Non-blocking recv on a freshly bound socket should immediately return Ok(None) (EAGAIN).
        assert_eq!(sock.try_recv().unwrap(), None);
        assert_eq!(sock.try_recv_bounded().unwrap(), RecvOutcome::WouldBlock);
    }

    #[test]
    fn bounded_drain_yields_after_budget_and_only_wouldblock_on_eagain() {
        let (rx, tx) = UnixDatagram::pair().unwrap();
        rx.set_nonblocking(true).unwrap();
        for _ in 0..5 {
            tx.send(b"add@/devices/fake\0SUBSYSTEM=hid\0").unwrap();
        }
        // First bounded call drains 3 rejected datagrams and yields without claiming EAGAIN.
        assert_eq!(
            recv_verified_uevent_bounded(rx.as_raw_fd(), 3).unwrap(),
            RecvOutcome::Yield
        );
        // Second call drains the remaining 2 datagrams and then observes true EAGAIN.
        assert_eq!(
            recv_verified_uevent_bounded(rx.as_raw_fd(), 3).unwrap(),
            RecvOutcome::WouldBlock
        );
    }

    #[test]
    fn read_device_reports_per_interface_authorization() {
        let root = std::env::temp_dir().join(format!("usbguard-rs-ifauth-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let dev = root.join("devices/pci0/usb1/1-1");
        fs::create_dir_all(dev.join("1-1:1.0")).unwrap();
        fs::create_dir_all(dev.join("1-1:1.1")).unwrap();
        let mut d = vec![18u8, 1, 0, 2, 0, 0, 0, 64, 0x50, 0x10, 0x07, 0x04, 0, 5, 1, 2, 3, 1];
        d.extend_from_slice(&[9, 2, 27, 0, 2, 1, 0, 0x80, 50]);
        d.extend_from_slice(&[9, 4, 0, 0, 0, 0x03, 0x01, 0x01, 0]); // HID keyboard
        d.extend_from_slice(&[9, 4, 1, 0, 0, 0x0b, 0x00, 0x00, 0]); // CCID
        fs::write(dev.join("descriptors"), &d).unwrap();
        fs::write(dev.join("product"), "YubiKey\n").unwrap();
        fs::write(dev.join("authorized"), "1\n").unwrap();
        fs::write(dev.join("1-1:1.0/bInterfaceNumber"), "00\n").unwrap();
        fs::write(dev.join("1-1:1.0/authorized"), "0\n").unwrap();
        fs::write(dev.join("1-1:1.1/bInterfaceNumber"), "01\n").unwrap();
        fs::write(dev.join("1-1:1.1/authorized"), "1\n").unwrap();

        let snap = LinuxSysFs::new(&root).read_device("/devices/pci0/usb1/1-1").unwrap();
        let auth = |n: u8| snap.interfaces.iter().find(|i| i.interface_number == n).unwrap().authorized;
        assert!(snap.authorized);
        assert!(!auth(0), "deauthorized HID interface must be reported as such");
        assert!(auth(1));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn headless_event_loop_fires_tick_immediately_when_deadline_elapsed() {
        let ev_loop = LinuxEventLoop::new(None).unwrap();
        ev_loop.next_tick.set(Instant::now());
        assert_eq!(ev_loop.next_wakeup().unwrap(), UEventWakeup::Tick);
    }
}
