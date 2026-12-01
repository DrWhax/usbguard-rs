#![forbid(unsafe_code)]

//! Thunderbolt secure-connect key store.
//!
//! One file per device: `<dir>/<unique_id>.key`, 64 hex digits and a newline,
//! mode `0600`, in a directory that only its owner can write (`0700` when created
//! here). Files are opened with `O_NOFOLLOW | O_CLOEXEC` and checked with `fstat`
//! on the open descriptor. Keys never leave this module except as
//! [`ThunderboltKey`], whose `Debug` output is redacted.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use usbguard_core::thunderbolt::{TB_KEY_LEN, ThunderboltKey, normalize_uuid};

use crate::SysFsError;
use crate::oflags::{O_CLOEXEC, O_NOFOLLOW};
use crate::policy_fs::write_policy_atomic;

/// Key directory below the daemon's state directory.
pub const TB_KEY_SUBDIR: &str = "thunderbolt/keys";

/// Storage for per-device keys, keyed by `unique_id`.
pub trait ThunderboltKeyStore: Send {
    /// `Ok(None)` when no key is stored for the device.
    fn load(&self, unique_id: &str) -> Result<Option<ThunderboltKey>, SysFsError>;
    /// Stores (or replaces) the key for the device.
    fn store(&mut self, unique_id: &str, key: &ThunderboltKey) -> Result<(), SysFsError>;
    /// Deletes the key. `Ok(false)` when none was stored.
    fn remove(&mut self, unique_id: &str) -> Result<bool, SysFsError>;
    /// Generates a new random key.
    fn generate(&mut self) -> Result<ThunderboltKey, SysFsError>;
    /// Whether a key is stored, without loading it.
    fn contains(&self, unique_id: &str) -> Result<bool, SysFsError> {
        self.load(unique_id).map(|k| k.is_some())
    }
}

/// Used until the daemon configures a real store: holds no keys and refuses to
/// store any, so `key = "required"` devices stay blocked.
#[derive(Debug, Default)]
pub struct DisabledKeyStore;

impl ThunderboltKeyStore for DisabledKeyStore {
    fn load(&self, _unique_id: &str) -> Result<Option<ThunderboltKey>, SysFsError> {
        Ok(None)
    }
    fn store(&mut self, _unique_id: &str, _key: &ThunderboltKey) -> Result<(), SysFsError> {
        Err(SysFsError::Io(String::from("no Thunderbolt key store is configured")))
    }
    fn remove(&mut self, _unique_id: &str) -> Result<bool, SysFsError> {
        Ok(false)
    }
    fn generate(&mut self) -> Result<ThunderboltKey, SysFsError> {
        Err(SysFsError::Io(String::from("no Thunderbolt key store is configured")))
    }
}

/// File-backed key store.
#[derive(Debug, Clone)]
pub struct FileKeyStore {
    dir: PathBuf,
    /// Require files and the directory to be owned by uid 0 (off only in tests).
    require_root_owned: bool,
}

impl FileKeyStore {
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>, require_root_owned: bool) -> Self {
        Self {
            dir: dir.into(),
            require_root_owned,
        }
    }

    /// Store in `<state_dir>/thunderbolt/keys`.
    #[must_use]
    pub fn in_state_dir(state_dir: &Path, require_root_owned: bool) -> Self {
        Self::new(state_dir.join(TB_KEY_SUBDIR), require_root_owned)
    }

    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn key_path(&self, unique_id: &str) -> Result<PathBuf, SysFsError> {
        let uuid = normalize_uuid(unique_id)
            .ok_or_else(|| SysFsError::InvalidDevice(format!("invalid unique_id {unique_id:?}")))?;
        Ok(self.dir.join(format!("{uuid}.key")))
    }

    /// The directory that holds the key directory must not let anyone else
    /// replace it: not a symlink, owned by root (outside tests), and not writable
    /// by group or others unless it is sticky (like `/tmp`).
    fn check_parent(&self) -> Result<(), SysFsError> {
        let Some(parent) = self.dir.parent().filter(|p| !p.as_os_str().is_empty()) else {
            return Ok(());
        };
        let meta = match fs::symlink_metadata(parent) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(SysFsError::Io(format!("{}: {e}", parent.display()))),
        };
        if !meta.is_dir() {
            return Err(SysFsError::Io(format!(
                "{}: parent of the key store is not a directory (or is a symlink)",
                parent.display()
            )));
        }
        let sticky = meta.mode() & 0o1000 != 0;
        if meta.mode() & 0o022 != 0 && !sticky {
            return Err(SysFsError::Io(format!(
                "{}: parent of the key store is writable by group or others",
                parent.display()
            )));
        }
        if self.require_root_owned && meta.uid() != 0 {
            return Err(SysFsError::Io(format!(
                "{}: parent of the key store must be owned by uid 0",
                parent.display()
            )));
        }
        Ok(())
    }

    /// `Ok(false)` when the directory does not exist yet.
    fn check_dir(&self) -> Result<bool, SysFsError> {
        self.check_parent()?;
        let meta = match fs::symlink_metadata(&self.dir) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(SysFsError::Io(format!("{}: {e}", self.dir.display()))),
        };
        if !meta.is_dir() {
            return Err(SysFsError::Io(format!(
                "{}: key store is not a directory (or is a symlink)",
                self.dir.display()
            )));
        }
        if meta.mode() & 0o077 != 0 {
            return Err(SysFsError::Io(format!(
                "{}: key store directory must not be accessible by group or others (mode {:04o})",
                self.dir.display(),
                meta.mode() & 0o7777
            )));
        }
        if self.require_root_owned && meta.uid() != 0 {
            return Err(SysFsError::Io(format!(
                "{}: key store directory must be owned by uid 0",
                self.dir.display()
            )));
        }
        Ok(true)
    }

    /// Whether a key file exists, without reading it.
    pub fn has_key(&self, unique_id: &str) -> Result<bool, SysFsError> {
        let path = self.key_path(unique_id)?;
        if !self.check_dir()? {
            return Ok(false);
        }
        match fs::symlink_metadata(&path) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(SysFsError::Io(format!("{}: {e}", path.display()))),
        }
    }
}

impl ThunderboltKeyStore for FileKeyStore {
    fn load(&self, unique_id: &str) -> Result<Option<ThunderboltKey>, SysFsError> {
        let path = self.key_path(unique_id)?;
        if !self.check_dir()? {
            return Ok(None);
        }
        let mut f = match OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW | O_CLOEXEC)
            .open(&path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(SysFsError::Io(format!("{}: {e}", path.display()))),
        };
        let meta = f
            .metadata()
            .map_err(|e| SysFsError::Io(format!("{}: {e}", path.display())))?;
        if !meta.file_type().is_file() {
            return Err(SysFsError::Io(format!("{}: not a regular file", path.display())));
        }
        if meta.mode() & 0o077 != 0 {
            return Err(SysFsError::Io(format!(
                "{}: key file must be mode 0600 or 0400 (found {:04o})",
                path.display(),
                meta.mode() & 0o7777
            )));
        }
        if self.require_root_owned && meta.uid() != 0 {
            return Err(SysFsError::Io(format!("{}: key file must be owned by uid 0", path.display())));
        }
        let mut buf = String::new();
        Read::by_ref(&mut f)
            .take(128)
            .read_to_string(&mut buf)
            .map_err(|e| SysFsError::Io(format!("{}: {e}", path.display())))?;
        let key = ThunderboltKey::parse_hex(&buf)
            .ok_or_else(|| SysFsError::Io(format!("{}: corrupt key file", path.display())));
        let mut bytes = buf.into_bytes();
        bytes.fill(0);
        std::hint::black_box(&bytes);
        key.map(Some)
    }

    fn store(&mut self, unique_id: &str, key: &ThunderboltKey) -> Result<(), SysFsError> {
        let path = self.key_path(unique_id)?;
        if !self.check_dir()? {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&self.dir)
                .map_err(|e| SysFsError::Io(format!("{}: {e}", self.dir.display())))?;
            self.check_dir()?;
        }
        let mut content = key.to_hex();
        content.push('\n');
        let res = write_policy_atomic(&path, &content).map_err(|e| SysFsError::Io(e.to_string()));
        let mut bytes = content.into_bytes();
        bytes.fill(0);
        std::hint::black_box(&bytes);
        res
    }

    fn remove(&mut self, unique_id: &str) -> Result<bool, SysFsError> {
        let path = self.key_path(unique_id)?;
        if !self.check_dir()? {
            return Ok(false);
        }
        match fs::remove_file(&path) {
            Ok(()) => {
                if let Ok(d) = File::open(&self.dir) {
                    let _ = d.sync_all();
                }
                Ok(true)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(SysFsError::Io(format!("{}: {e}", path.display()))),
        }
    }

    fn generate(&mut self) -> Result<ThunderboltKey, SysFsError> {
        random_key(Path::new("/dev/urandom"))
    }

    fn contains(&self, unique_id: &str) -> Result<bool, SysFsError> {
        self.has_key(unique_id)
    }
}

/// Reads a key from the kernel CSPRNG. Refuses anything but a character device.
fn random_key(source: &Path) -> Result<ThunderboltKey, SysFsError> {
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_CLOEXEC)
        .open(source)
        .map_err(|e| SysFsError::Io(format!("{}: {e}", source.display())))?;
    let is_char = f
        .metadata()
        .map(|m| m.file_type().is_char_device())
        .unwrap_or(false);
    if !is_char {
        return Err(SysFsError::Io(format!("{}: not a character device", source.display())));
    }
    let mut bytes = [0u8; TB_KEY_LEN];
    f.read_exact(&mut bytes)
        .map_err(|e| SysFsError::Io(format!("{}: {e}", source.display())))?;
    let key = ThunderboltKey::from_bytes(bytes);
    bytes.fill(0);
    Ok(key)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    const UUID: &str = "d4030000-0080-7708-2297-b11c0a20b021";

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "usbguard-tbkeys-{tag}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            DirBuilder::new().recursive(true).mode(0o700).create(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn store_load_remove_roundtrip() {
        let t = TempDir::new("rt");
        let mut s = FileKeyStore::in_state_dir(&t.0, false);
        assert_eq!(s.load(UUID).unwrap(), None);
        assert!(!s.has_key(UUID).unwrap());

        let k = s.generate().unwrap();
        assert_ne!(k, ThunderboltKey::from_bytes([0; TB_KEY_LEN]));
        // Upper-case UUIDs map to the same file.
        s.store(&UUID.to_uppercase(), &k).unwrap();
        assert_eq!(s.load(UUID).unwrap(), Some(k.clone()));
        assert!(s.has_key(UUID).unwrap());

        let dir_mode = fs::metadata(s.dir()).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        let file = s.dir().join(format!("{UUID}.key"));
        assert_eq!(fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::read_to_string(&file).unwrap(), format!("{}\n", k.to_hex()));

        assert!(s.remove(UUID).unwrap());
        assert!(!s.remove(UUID).unwrap());
        assert_eq!(s.load(UUID).unwrap(), None);
    }

    #[test]
    fn two_generated_keys_differ() {
        let t = TempDir::new("rand");
        let mut s = FileKeyStore::new(&t.0, false);
        assert_ne!(s.generate().unwrap(), s.generate().unwrap());
    }

    #[test]
    fn rejects_bad_ids_permissions_symlinks_and_corruption() {
        let t = TempDir::new("bad");
        let mut s = FileKeyStore::new(t.0.join("keys"), false);
        let k = s.generate().unwrap();
        for bad in ["../../etc/passwd", "", "x.key", "d4030000-0080-7708-2297-b11c0a20b02/"] {
            assert!(s.store(bad, &k).is_err(), "{bad}");
            assert!(s.load(bad).is_err(), "{bad}");
        }

        s.store(UUID, &k).unwrap();
        let file = s.dir().join(format!("{UUID}.key"));

        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(s.load(UUID).is_err(), "world-readable key file");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();

        fs::set_permissions(s.dir(), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(s.load(UUID).is_err(), "group/world-accessible directory");
        fs::set_permissions(s.dir(), fs::Permissions::from_mode(0o700)).unwrap();

        fs::write(&file, "not hex\n").unwrap();
        assert!(s.load(UUID).is_err(), "corrupt key");

        fs::remove_file(&file).unwrap();
        let target = t.0.join("elsewhere.key");
        fs::write(&target, format!("{}\n", k.to_hex())).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&target, &file).unwrap();
        assert!(s.load(UUID).is_err(), "symlinked key file");
    }

    #[test]
    fn writable_parent_directory_is_refused() {
        let t = TempDir::new("parent");
        let parent = t.0.join("thunderbolt");
        DirBuilder::new().mode(0o700).create(&parent).unwrap();
        let mut s = FileKeyStore::new(parent.join("keys"), false);
        let k = s.generate().unwrap();
        s.store(UUID, &k).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(s.load(UUID).is_err(), "anyone could swap the key directory");
        assert!(s.store(UUID, &k).is_err());
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o1777)).unwrap();
        assert!(s.load(UUID).is_ok(), "sticky directories cannot be swapped by others");
    }

    #[test]
    fn symlinked_store_directory_is_refused() {
        let t = TempDir::new("dirlink");
        let real = t.0.join("real");
        DirBuilder::new().mode(0o700).create(&real).unwrap();
        symlink(&real, t.0.join("keys")).unwrap();
        let mut s = FileKeyStore::new(t.0.join("keys"), false);
        let k = s.generate().unwrap();
        assert!(s.store(UUID, &k).is_err());
        assert!(s.load(UUID).is_err());
    }

    #[test]
    fn root_ownership_is_enforced_when_required() {
        // Test processes normally run as a regular user.
        let t = TempDir::new("root");
        let mut user = FileKeyStore::new(&t.0, false);
        let k = user.generate().unwrap();
        user.store(UUID, &k).unwrap();
        let strict = FileKeyStore::new(&t.0, true);
        if fs::metadata(&t.0).unwrap().uid() != 0 {
            assert!(strict.load(UUID).is_err());
        }
    }

    #[test]
    fn random_source_must_be_a_character_device() {
        let t = TempDir::new("src");
        let fake = t.0.join("urandom");
        fs::write(&fake, [0u8; 64]).unwrap();
        assert!(random_key(&fake).is_err());
    }

    #[test]
    fn disabled_store_holds_nothing() {
        let mut s = DisabledKeyStore;
        assert_eq!(s.load(UUID).unwrap(), None);
        assert!(s.generate().is_err());
        assert!(s.store(UUID, &ThunderboltKey::from_bytes([1; TB_KEY_LEN])).is_err());
    }
}
