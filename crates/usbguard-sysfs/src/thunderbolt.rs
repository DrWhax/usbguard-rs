//! Linux `/sys/bus/thunderbolt` reader and `boltd` detection.
//!
//! Read-only: nothing here writes `authorized`, `key` or `boot_acl`, and the `key`
//! attribute is only checked for existence, never read.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use usbguard_core::thunderbolt::{
    BoltStatus, ChallengeResult, RawThunderboltDevice, ThunderboltKey, RawThunderboltDomain, ThunderboltDevice, ThunderboltDomain,
    parse_device_name, route_depth,
};
use usbguard_core::uevent::parse_sysfs_uevent_file;

use crate::linux::LinuxSysFs;
use crate::oflags::{O_CLOEXEC, O_NOFOLLOW};
use crate::{SysFsError, ThunderboltBackend};

/// `EKEYREJECTED` (asm-generic): the device failed the key challenge. The value
/// differs on mips, alpha, sparc and parisc, which this crate does not build for
/// (see `oflags`, which refuses unknown architectures).
const EKEYREJECTED: i32 = 129;

const DEVTYPE_DOMAIN: &str = "thunderbolt_domain";
const DEVTYPE_DEVICE: &str = "thunderbolt_device";

impl LinuxSysFs {
    /// Canonical paths (relative to the sysfs root, with a leading `/`) of every
    /// `/sys/bus/thunderbolt/devices` entry whose `uevent` has `DEVTYPE == devtype`.
    fn thunderbolt_entries(&self, devtype: &str) -> Result<Vec<(String, PathBuf)>, SysFsError> {
        let bus_dir = self.sysfs_root.join("bus/thunderbolt/devices");
        let entries = match fs::read_dir(&bus_dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(SysFsError::Io(format!("{}: {e}", bus_dir.display()))),
        };
        let root_canon = fs::canonicalize(&self.sysfs_root)
            .map_err(|e| SysFsError::Io(format!("{}: {e}", self.sysfs_root.display())))?;

        let mut out = Vec::new();
        for entry in entries.flatten() {
            let Ok(canon) = fs::canonicalize(entry.path()) else {
                continue;
            };
            if !canon.starts_with(&root_canon) {
                continue;
            }
            let uevent_txt = Self::read_attr_string(&canon, "uevent", true).unwrap_or_default();
            let attrs = parse_sysfs_uevent_file(&uevent_txt).unwrap_or_default();
            if attrs.get("DEVTYPE").map(String::as_str) != Some(devtype) {
                continue;
            }
            if let Ok(rel) = canon.strip_prefix(&root_canon) {
                out.push((format!("/{}", rel.display()), canon.clone()));
            }
        }
        Ok(out)
    }

    /// `Ok(None)` when the attribute does not exist.
    fn read_optional_attr(dir: &Path, name: &str) -> Result<Option<String>, SysFsError> {
        if fs::symlink_metadata(dir.join(name)).is_err() {
            return Ok(None);
        }
        match Self::read_attr_string(dir, name, false) {
            Ok(v) => Ok(Some(v)),
            Err(SysFsError::NotFound(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Resolves `sysfs_path` and checks that it is a Thunderbolt device that is not
    /// a host router, before anything is written to it.
    fn thunderbolt_device_dir(&self, sysfs_path: &str) -> Result<PathBuf, SysFsError> {
        let dir = self.resolve_device_dir(sysfs_path)?;
        let uevent_txt = Self::read_attr_string(&dir, "uevent", false)?;
        let attrs = parse_sysfs_uevent_file(&uevent_txt).unwrap_or_default();
        if attrs.get("DEVTYPE").map(String::as_str) != Some(DEVTYPE_DEVICE) {
            return Err(SysFsError::InvalidDevice(format!(
                "{sysfs_path}: not a {DEVTYPE_DEVICE}"
            )));
        }
        let name = Self::file_name(&dir, sysfs_path)?;
        match parse_device_name(&name) {
            Some((_, route)) if route != 0 => Ok(dir),
            _ => Err(SysFsError::InvalidDevice(format!(
                "{sysfs_path}: not a Thunderbolt device (host router or bad name)"
            ))),
        }
    }

    fn file_name(dir: &Path, sysfs_path: &str) -> Result<String, SysFsError> {
        dir.file_name()
            .and_then(|n| n.to_str())
            .map(str::to_owned)
            .ok_or_else(|| SysFsError::InvalidDevice(sysfs_path.to_owned()))
    }
}

impl ThunderboltBackend for LinuxSysFs {
    fn list_thunderbolt_domains(&self) -> Result<Vec<ThunderboltDomain>, SysFsError> {
        let mut domains = Vec::new();
        for (sysfs_path, dir) in self.thunderbolt_entries(DEVTYPE_DOMAIN)? {
            let name = Self::file_name(&dir, &sysfs_path)?;
            let raw = RawThunderboltDomain {
                security: Self::read_attr_string(&dir, "security", false)?,
                iommu_dma_protection: Self::read_optional_attr(&dir, "iommu_dma_protection")?,
                deauthorization: Self::read_optional_attr(&dir, "deauthorization")?,
                boot_acl: Self::read_optional_attr(&dir, "boot_acl")?,
                sysfs_path,
                name,
            };
            domains.push(
                ThunderboltDomain::from_raw(raw).map_err(|e| SysFsError::InvalidDevice(e.to_string()))?,
            );
        }
        domains.sort_by_key(|d| d.index);
        Ok(domains)
    }

    fn list_thunderbolt_device_paths(&self) -> Result<Vec<String>, SysFsError> {
        let mut keyed = Vec::new();
        for (sysfs_path, dir) in self.thunderbolt_entries(DEVTYPE_DEVICE)? {
            let Some(name) = dir.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            // Unparseable names are still listed (sorted last) so that callers see
            // them and fail closed, instead of silently skipping a device.
            let (domain, route) = parse_device_name(name).unwrap_or((u32::MAX, u64::MAX));
            if route == 0 {
                continue; // host router
            }
            keyed.push(((domain, route_depth(route), route), sysfs_path));
        }
        keyed.sort();
        Ok(keyed.into_iter().map(|(_, p)| p).collect())
    }

    fn read_thunderbolt_device(&self, sysfs_path: &str) -> Result<ThunderboltDevice, SysFsError> {
        let dir = self.resolve_device_dir(sysfs_path)?;
        let uevent_txt = Self::read_attr_string(&dir, "uevent", false)?;
        let attrs = parse_sysfs_uevent_file(&uevent_txt).unwrap_or_default();
        if attrs.get("DEVTYPE").map(String::as_str) != Some(DEVTYPE_DEVICE) {
            return Err(SysFsError::InvalidDevice(format!(
                "{sysfs_path}: not a {DEVTYPE_DEVICE}"
            )));
        }
        let raw = RawThunderboltDevice {
            name: Self::file_name(&dir, sysfs_path)?,
            authorized: Self::read_attr_string(&dir, "authorized", false)?,
            unique_id: Self::read_attr_string(&dir, "unique_id", false)?,
            vendor: Self::read_optional_attr(&dir, "vendor")?,
            device: Self::read_optional_attr(&dir, "device")?,
            vendor_name: Self::read_optional_attr(&dir, "vendor_name")?,
            device_name: Self::read_optional_attr(&dir, "device_name")?,
            generation: Self::read_optional_attr(&dir, "generation")?,
            boot: Self::read_optional_attr(&dir, "boot")?,
            key_attr_present: fs::symlink_metadata(dir.join("key")).is_ok(),
            sysfs_path: sysfs_path.to_owned(),
        };
        ThunderboltDevice::from_raw(raw).map_err(|e| SysFsError::InvalidDevice(format!("{sysfs_path}: {e}")))
    }

    fn authorize_thunderbolt(&mut self, sysfs_path: &str, clear_key: bool) -> Result<(), SysFsError> {
        let dir = self.thunderbolt_device_dir(sysfs_path)?;
        if clear_key && fs::symlink_metadata(dir.join("key")).is_ok() {
            Self::write_attr(&dir, "key", "\n")?;
        }
        Self::write_attr(&dir, "authorized", "1")
    }

    fn deauthorize_thunderbolt(&mut self, sysfs_path: &str) -> Result<(), SysFsError> {
        let dir = self.thunderbolt_device_dir(sysfs_path)?;
        if Self::read_attr_string(&dir, "authorized", false)?.trim() == "0" {
            return Ok(());
        }
        Self::write_attr(&dir, "authorized", "0")
    }

    fn challenge_thunderbolt(
        &mut self,
        sysfs_path: &str,
        key: &ThunderboltKey,
    ) -> Result<ChallengeResult, SysFsError> {
        let dir = self.thunderbolt_device_dir(sysfs_path)?;
        if fs::symlink_metadata(dir.join("key")).is_err() {
            return Err(SysFsError::InvalidDevice(format!(
                "{sysfs_path}: device has no key attribute (no secure connect)"
            )));
        }
        write_key_attr(&dir, key)?;
        let p = dir.join("authorized");
        let write = OpenOptions::new()
            .write(true)
            .custom_flags(O_NOFOLLOW | O_CLOEXEC)
            .open(&p)
            .and_then(|mut f| f.write_all(b"2"));
        match write {
            Ok(()) => Ok(ChallengeResult::Accepted),
            Err(e) if e.raw_os_error() == Some(EKEYREJECTED) => Ok(ChallengeResult::Rejected),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(19) => {
                Err(SysFsError::NotFound(p.display().to_string()))
            }
            Err(e) => Err(SysFsError::Io(format!("{}: {e}", p.display()))),
        }
    }

    fn write_thunderbolt_boot_acl(&mut self, domain_path: &str, value: &str) -> Result<(), SysFsError> {
        let dir = self.resolve_device_dir(domain_path)?;
        let uevent_txt = Self::read_attr_string(&dir, "uevent", false)?;
        let attrs = parse_sysfs_uevent_file(&uevent_txt).unwrap_or_default();
        if attrs.get("DEVTYPE").map(String::as_str) != Some(DEVTYPE_DOMAIN) {
            return Err(SysFsError::InvalidDevice(format!("{domain_path}: not a {DEVTYPE_DOMAIN}")));
        }
        if fs::symlink_metadata(dir.join("boot_acl")).is_err() {
            return Err(SysFsError::InvalidDevice(format!("{domain_path}: no boot_acl attribute")));
        }
        Self::write_attr(&dir, "boot_acl", value)
    }

    fn enroll_thunderbolt(&mut self, sysfs_path: &str, key: &ThunderboltKey) -> Result<(), SysFsError> {
        let dir = self.thunderbolt_device_dir(sysfs_path)?;
        if fs::symlink_metadata(dir.join("key")).is_err() {
            return Err(SysFsError::InvalidDevice(format!(
                "{sysfs_path}: device has no key attribute (no secure connect)"
            )));
        }
        write_key_attr(&dir, key)?;
        Self::write_attr(&dir, "authorized", "1")
    }
}

/// Writes the key's hex form to the `key` attribute, then overwrites the
/// temporary buffer (best effort).
fn write_key_attr(dir: &Path, key: &ThunderboltKey) -> Result<(), SysFsError> {
    let hex = key.to_hex();
    let res = LinuxSysFs::write_attr(dir, "key", &hex);
    let mut bytes = hex.into_bytes();
    bytes.fill(0);
    std::hint::black_box(&bytes);
    res
}

/// Best-effort `boltd` detection. `root` is `/` on a live system.
///
/// - `running`: a process named `boltd` whose real and effective UID are 0. A
///   process of another user with that name does not count, so an unprivileged
///   user cannot switch off Thunderbolt enforcement by naming a process `boltd`.
///   Under `hidepid`, unprivileged callers may not see it.
/// - `unit_installed`: a `bolt.service` unit file exists in a standard unit directory.
/// - `unit_masked`: `bolt.service` in `/etc/systemd/system` or `/run/systemd/system`
///   is a symlink to `/dev/null`.
#[must_use]
pub fn bolt_status(root: &Path) -> BoltStatus {
    BoltStatus {
        running: boltd_running(&root.join("proc")),
        unit_installed: [
            "usr/lib/systemd/system/bolt.service",
            "lib/systemd/system/bolt.service",
            "etc/systemd/system/bolt.service",
        ]
        .iter()
        .any(|p| fs::symlink_metadata(root.join(p)).is_ok()),
        unit_masked: ["etc/systemd/system/bolt.service", "run/systemd/system/bolt.service"]
            .iter()
            .any(|p| fs::read_link(root.join(p)).is_ok_and(|t| t == Path::new("/dev/null"))),
    }
}

fn boltd_running(proc_dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(proc_dir) else {
        return false;
    };
    entries.flatten().any(|e| {
        let is_pid = e
            .file_name()
            .to_str()
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
        if !is_pid {
            return false;
        }
        let Ok(f) = fs::File::open(e.path().join("comm")) else {
            return false;
        };
        let mut buf = Vec::new();
        if f.take(64).read_to_end(&mut buf).is_err() {
            return false;
        }
        buf.strip_suffix(b"\n").unwrap_or(&buf) == b"boltd" && runs_as_root(&e.path())
    })
}

/// Real and effective UID 0, from the `Uid:` line of `/proc/<pid>/status`. The
/// owner of `/proc/<pid>` is not enough: non-dumpable processes show as root there.
fn runs_as_root(pid_dir: &Path) -> bool {
    let Ok(f) = fs::File::open(pid_dir.join("status")) else {
        return false;
    };
    let mut buf = String::new();
    if f.take(8192).read_to_string(&mut buf).is_err() {
        return false;
    }
    buf.lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .is_some_and(|rest| {
            let mut ids = rest.split_whitespace();
            ids.next() == Some("0") && ids.next() == Some("0")
        })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    use usbguard_core::thunderbolt::{Authorized, SecurityLevel};

    const UUID: &str = "d4030000-0080-7708-2297-b11c0a20b021";

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "usbguard-tb-{tag}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write(dir: &Path, name: &str, v: &str) {
        fs::write(dir.join(name), v).unwrap();
    }

    /// Builds a fake sysfs tree: domain0 (host router 0-0, device 0-1, child 0-301,
    /// an XDomain 0-3) plus the bus symlinks.
    fn fake_sysfs(root: &Path, security: &str, with_boot_acl: bool) {
        let nhi = root.join("devices/pci0000:00/0000:00:0d.2");
        let domain = nhi.join("domain0");
        let host = domain.join("0-0");
        let dev = host.join("0-1");
        let child = dev.join("0-301");
        let xd = host.join("0-3");
        for d in [&domain, &host, &dev, &child, &xd] {
            fs::create_dir_all(d).unwrap();
        }
        write(&domain, "uevent", "DEVTYPE=thunderbolt_domain\n");
        write(&domain, "security", &format!("{security}\n"));
        write(&domain, "iommu_dma_protection", "1\n");
        write(&domain, "deauthorization", "0\n");
        if with_boot_acl {
            write(&domain, "boot_acl", &format!("{UUID},,,\n"));
        }

        write(&host, "uevent", "DEVTYPE=thunderbolt_device\n");
        write(&host, "authorized", "1\n");
        write(&host, "unique_id", "00000000-0000-0000-0000-000000000000\n");

        for (d, auth) in [(&dev, "0"), (&child, "1")] {
            write(d, "uevent", "DEVTYPE=thunderbolt_device\n");
            write(d, "authorized", &format!("{auth}\n"));
            write(d, "unique_id", &format!("{}\n", UUID.to_uppercase()));
            write(d, "vendor", "0x108\n");
            write(d, "device", "0x2031\n");
            write(d, "vendor_name", "Example Corp\n");
            write(d, "device_name", "TB4 Dock\n");
            write(d, "generation", "4\n");
            write(d, "boot", "0\n");
        }
        write(&child, "key", "");

        write(&xd, "uevent", "DEVTYPE=thunderbolt_xdomain\n");

        let bus = root.join("bus/thunderbolt/devices");
        fs::create_dir_all(&bus).unwrap();
        for (name, target) in [
            ("domain0", &domain),
            ("0-0", &host),
            ("0-1", &dev),
            ("0-301", &child),
            ("0-3", &xd),
        ] {
            symlink(target, bus.join(name)).unwrap();
        }
    }

    #[test]
    fn no_thunderbolt_bus_is_empty_not_error() {
        let t = TempDir::new("empty");
        let fs_ = LinuxSysFs::new(&t.0);
        assert!(fs_.list_thunderbolt_domains().unwrap().is_empty());
        assert!(fs_.list_thunderbolt_device_paths().unwrap().is_empty());
    }

    #[test]
    fn reads_domains_and_devices_skipping_host_router_and_xdomain() {
        let t = TempDir::new("tree");
        fake_sysfs(&t.0, "user", true);
        let fs_ = LinuxSysFs::new(&t.0);

        let domains = fs_.list_thunderbolt_domains().unwrap();
        assert_eq!(domains.len(), 1);
        let d = &domains[0];
        assert_eq!(d.security, SecurityLevel::User);
        assert!(d.iommu_dma_protection);
        assert!(!d.deauthorization);
        assert_eq!(d.boot_acl.as_ref().unwrap().entries, vec![UUID.to_owned()]);

        let paths = fs_.list_thunderbolt_device_paths().unwrap();
        assert_eq!(paths.len(), 2, "{paths:?}");
        assert!(paths[0].ends_with("/0-1"), "parent first: {paths:?}");
        assert!(paths[1].ends_with("/0-301"));

        let dev = fs_.read_thunderbolt_device(&paths[0]).unwrap();
        assert_eq!(dev.authorized, Authorized::No);
        assert_eq!(dev.unique_id, UUID);
        assert!(!dev.key_supported);
        let child = fs_.read_thunderbolt_device(&paths[1]).unwrap();
        assert_eq!(child.authorized, Authorized::Yes);
        assert!(child.key_supported);
        assert_eq!(child.depth(), 2);
    }

    #[test]
    fn missing_boot_acl_is_none() {
        let t = TempDir::new("noacl");
        fake_sysfs(&t.0, "none", false);
        let domains = LinuxSysFs::new(&t.0).list_thunderbolt_domains().unwrap();
        assert_eq!(domains[0].security, SecurityLevel::None);
        assert!(domains[0].boot_acl.is_none());
    }

    #[test]
    fn read_rejects_non_device_paths() {
        let t = TempDir::new("reject");
        fake_sysfs(&t.0, "user", false);
        let fs_ = LinuxSysFs::new(&t.0);
        // XDomain and domain directories are not devices.
        assert!(fs_
            .read_thunderbolt_device("/devices/pci0000:00/0000:00:0d.2/domain0/0-0/0-3")
            .is_err());
        assert!(fs_.read_thunderbolt_device("/devices/pci0000:00/0000:00:0d.2/domain0").is_err());
        // The host router is never a device.
        assert!(fs_
            .read_thunderbolt_device("/devices/pci0000:00/0000:00:0d.2/domain0/0-0")
            .is_err());
        // Traversal.
        assert!(fs_.read_thunderbolt_device("/devices/../../etc").is_err());
    }

    #[test]
    fn writes_only_to_real_devices() {
        let t = TempDir::new("write");
        fake_sysfs(&t.0, "secure", false);
        let mut fs_ = LinuxSysFs::new(&t.0);
        let base = "/devices/pci0000:00/0000:00:0d.2/domain0/0-0";
        let dev = t.0.join("devices/pci0000:00/0000:00:0d.2/domain0/0-0/0-1");
        let child = dev.join("0-301");

        // Regular files are not truncated like sysfs attributes, so check the
        // written prefix only.
        let read = |p: &Path| fs::read_to_string(p).unwrap();

        fs_.authorize_thunderbolt(&format!("{base}/0-1"), true).unwrap();
        assert!(read(&dev.join("authorized")).starts_with('1'));
        assert!(!dev.join("key").exists(), "no key attribute: nothing written");

        fs::write(child.join("authorized"), "0\n").unwrap();
        fs::write(child.join("key"), "").unwrap();
        fs_.authorize_thunderbolt(&format!("{base}/0-1/0-301"), true).unwrap();
        assert_eq!(read(&child.join("key")), "\n");
        assert!(read(&child.join("authorized")).starts_with('1'));

        fs_.deauthorize_thunderbolt(&format!("{base}/0-1")).unwrap();
        assert!(read(&dev.join("authorized")).starts_with('0'));
        // Already 0: nothing is written. A read-only file makes any write fail
        // (unless the tests run as root).
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dev.join("authorized"), fs::Permissions::from_mode(0o444)).unwrap();
            fs_.deauthorize_thunderbolt(&format!("{base}/0-1")).unwrap();
            fs::set_permissions(dev.join("authorized"), fs::Permissions::from_mode(0o644)).unwrap();
        }

        // Host router, XDomain, domain and traversal are refused.
        let host = t.0.join("devices/pci0000:00/0000:00:0d.2/domain0/0-0");
        assert!(fs_.authorize_thunderbolt(base, false).is_err());
        assert!(fs_.deauthorize_thunderbolt(base).is_err());
        assert_eq!(read(&host.join("authorized")), "1\n");
        assert!(fs_.authorize_thunderbolt(&format!("{base}/0-3"), false).is_err());
        assert!(fs_.deauthorize_thunderbolt("/devices/pci0000:00/0000:00:0d.2/domain0").is_err());
        assert!(fs_.authorize_thunderbolt("/devices/../x", false).is_err());
    }

    #[test]
    fn enroll_and_challenge_write_key_then_authorized() {
        let t = TempDir::new("secure");
        fake_sysfs(&t.0, "secure", false);
        let mut fs_ = LinuxSysFs::new(&t.0);
        let base = "/devices/pci0000:00/0000:00:0d.2/domain0/0-0";
        let child = t.0.join("devices/pci0000:00/0000:00:0d.2/domain0/0-0/0-1/0-301");
        let key = ThunderboltKey::from_bytes([0xab; 32]);

        fs::write(child.join("authorized"), "0\n").unwrap();
        fs_.enroll_thunderbolt(&format!("{base}/0-1/0-301"), &key).unwrap();
        assert_eq!(fs::read_to_string(child.join("key")).unwrap(), "ab".repeat(32));
        assert!(fs::read_to_string(child.join("authorized")).unwrap().starts_with('1'));

        fs::write(child.join("authorized"), "0\n").unwrap();
        assert_eq!(
            fs_.challenge_thunderbolt(&format!("{base}/0-1/0-301"), &key).unwrap(),
            ChallengeResult::Accepted
        );
        assert!(fs::read_to_string(child.join("authorized")).unwrap().starts_with('2'));

        // 0-1 has no key attribute: refused, nothing written.
        assert!(fs_.enroll_thunderbolt(&format!("{base}/0-1"), &key).is_err());
        assert!(fs_.challenge_thunderbolt(&format!("{base}/0-1"), &key).is_err());
        assert!(!t.0.join("devices/pci0000:00/0000:00:0d.2/domain0/0-0/0-1/key").exists());
    }

    #[test]
    fn boot_acl_write_only_to_domains() {
        let t = TempDir::new("acl");
        fake_sysfs(&t.0, "user", true);
        let mut fs_ = LinuxSysFs::new(&t.0);
        let domain = "/devices/pci0000:00/0000:00:0d.2/domain0";
        fs::write(t.0.join("devices/pci0000:00/0000:00:0d.2/domain0/boot_acl"), "").unwrap();
        fs_.write_thunderbolt_boot_acl(domain, ",,,").unwrap();
        assert_eq!(
            fs::read_to_string(t.0.join("devices/pci0000:00/0000:00:0d.2/domain0/boot_acl")).unwrap(),
            ",,,"
        );
        assert!(fs_.write_thunderbolt_boot_acl(&format!("{domain}/0-0/0-1"), ",,,").is_err());

        let t2 = TempDir::new("noacl2");
        fake_sysfs(&t2.0, "user", false);
        assert!(LinuxSysFs::new(&t2.0).write_thunderbolt_boot_acl(domain, ",").is_err());
    }

    #[test]
    fn bolt_detection() {
        let t = TempDir::new("bolt");
        assert_eq!(bolt_status(&t.0), BoltStatus::default());

        fs::create_dir_all(t.0.join("usr/lib/systemd/system")).unwrap();
        write(&t.0.join("usr/lib/systemd/system"), "bolt.service", "[Unit]\n");
        let s = bolt_status(&t.0);
        assert!(s.unit_installed && !s.unit_masked && !s.running);

        fs::create_dir_all(t.0.join("etc/systemd/system")).unwrap();
        symlink("/dev/null", t.0.join("etc/systemd/system/bolt.service")).unwrap();
        assert!(bolt_status(&t.0).unit_masked);

        // An unprivileged process named boltd does not count.
        let user = t.0.join("proc/77");
        fs::create_dir_all(&user).unwrap();
        write(&user, "comm", "boltd\n");
        write(&user, "status", "Name:\tboltd\nUid:\t1000\t1000\t1000\t1000\n");
        assert!(!bolt_status(&t.0).running);

        for (pid, comm) in [("1", "systemd\n"), ("42", "boltd\n"), ("self", "boltd\n")] {
            fs::create_dir_all(t.0.join("proc").join(pid)).unwrap();
            write(&t.0.join("proc").join(pid), "comm", comm);
            write(&t.0.join("proc").join(pid), "status", "Name:\tx\nUid:\t0\t0\t0\t0\n");
        }
        assert!(bolt_status(&t.0).running);
    }

    #[test]
    fn boltd_detection_ignores_non_pid_entries() {
        let t = TempDir::new("bolt-self");
        fs::create_dir_all(t.0.join("proc/self")).unwrap();
        write(&t.0.join("proc/self"), "comm", "boltd\n");
        fs::create_dir_all(t.0.join("proc/7")).unwrap();
        write(&t.0.join("proc/7"), "comm", "boltd-helper\n");
        assert!(!bolt_status(&t.0).running);
    }
}
