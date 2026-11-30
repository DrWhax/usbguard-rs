#![forbid(unsafe_code)]

//! Secure policy file/directory loading and atomic persistence.
//!
//! Fixes C++ Findings 22 and 24:
//! - Opens files with `O_NOFOLLOW | O_CLOEXEC` and validates `fstat` on the opened
//!   handle (no `stat`-before-`open` TOCTOU, no symlink following).
//! - Verifies regular file type, `uid == 0` ownership (when `require_root_owned`),
//!   and permissions strictly `0o600` or `0o400` (rejects `0o620`, `0o644`, SUID/SGID).
//! - Validates parent directories are not group- or world-writable.
//! - Saves policies atomically via `0o600` temp file + `sync_all()` + `rename()`.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use std::sync::atomic::{AtomicU64, Ordering};

use usbguard_core::config::{
    PolicyParseError, merge_policies, parse_policy_toml, parse_policy_toml_fragment,
    render_policy_toml, render_rules_fragment_toml,
};
use usbguard_core::policy::{Policy, PolicyRule};
use usbguard_core::thunderbolt::ThunderboltRule;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

const MAX_POLICY_FILE_BYTES: u64 = 1024 * 1024; // 1 MiB
use crate::oflags::{O_CLOEXEC, O_NOFOLLOW};

#[derive(Debug, Clone, Copy)]
pub struct PolicyLoadOptions {
    pub check_permissions: bool,
    pub require_root_owned: bool,
}

impl Default for PolicyLoadOptions {
    fn default() -> Self {
        Self {
            check_permissions: true,
            require_root_owned: true,
        }
    }
}

#[derive(Debug)]
pub enum PolicyFsError {
    Io { path: PathBuf, source: std::io::Error },
    InsecurePermissions { path: PathBuf, detail: String },
    Parse { path: PathBuf, source: PolicyParseError },
}

impl fmt::Display for PolicyFsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => write!(f, "{}: I/O error: {source}", path.display()),
            Self::InsecurePermissions { path, detail } => {
                write!(f, "{}: insecure file permissions: {detail}", path.display())
            }
            Self::Parse { path, source } => write!(f, "{}: {source}", path.display()),
        }
    }
}

impl std::error::Error for PolicyFsError {}

/// Loads either a single `policy.toml` file or a directory of `*.toml` policy files
/// (sorted lexicographically) with strict TOCTOU-free `O_NOFOLLOW` + `fstat` validation.
pub fn load_policy_path(path: &Path, opts: PolicyLoadOptions) -> Result<Policy, PolicyFsError> {
    let meta = fs::symlink_metadata(path).map_err(|source| PolicyFsError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    if meta.file_type().is_symlink() {
        return Err(PolicyFsError::InsecurePermissions {
            path: path.to_path_buf(),
            detail: String::from("policy path must not be a symlink"),
        });
    }

    if meta.is_dir() {
        load_policy_dir(path, opts)
    } else {
        if opts.check_permissions {
            // A writable parent directory would let another user replace the policy
            // file (rename over it) between reloads, so check it like a drop-in dir.
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            validate_parent_dir(parent, opts.require_root_owned)?;
        }
        load_policy_file(path, opts)
    }
}

fn validate_parent_dir(parent: &Path, require_root_owned: bool) -> Result<(), PolicyFsError> {
    let parent_meta = fs::symlink_metadata(parent).map_err(|source| PolicyFsError::Io {
        path: parent.to_path_buf(),
        source,
    })?;
    if parent_meta.file_type().is_symlink() {
        return Err(PolicyFsError::InsecurePermissions {
            path: parent.to_path_buf(),
            detail: String::from("policy parent directory must not be a symlink"),
        });
    }
    if !parent_meta.is_dir() {
        return Err(PolicyFsError::InsecurePermissions {
            path: parent.to_path_buf(),
            detail: String::from("policy parent is not a directory"),
        });
    }
    // In non-root test runs (e.g. temp dirs inside sticky root-owned /tmp), allow sticky /tmp
    // as parent while still rejecting non-sticky writable directories. In production
    // (`require_root_owned == true`), reject even sticky world-writable parents.
    if !require_root_owned && parent_meta.uid() == 0 && (parent_meta.mode() & 0o1000) != 0 {
        return Ok(());
    }
    validate_dir_metadata(parent, &parent_meta, require_root_owned)
}

/// Loads a single policy file using `O_NOFOLLOW | O_CLOEXEC` and checks `fstat` on the open FD.
pub fn load_policy_file(path: &Path, opts: PolicyLoadOptions) -> Result<Policy, PolicyFsError> {
    load_policy_file_inner(path, opts, true)
}

fn load_policy_file_inner(
    path: &Path,
    opts: PolicyLoadOptions,
    allow_defaults: bool,
) -> Result<Policy, PolicyFsError> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_CLOEXEC)
        .open(path)
        .map_err(|source| PolicyFsError::Io {
            path: path.to_path_buf(),
            source,
        })?;

    let meta = file.metadata().map_err(|source| PolicyFsError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    if !meta.file_type().is_file() {
        return Err(PolicyFsError::InsecurePermissions {
            path: path.to_path_buf(),
            detail: String::from("not a regular file"),
        });
    }

    if opts.check_permissions {
        validate_file_metadata(path, &meta, opts.require_root_owned)?;
    }

    if meta.len() > MAX_POLICY_FILE_BYTES {
        return Err(PolicyFsError::InsecurePermissions {
            path: path.to_path_buf(),
            detail: String::from("file exceeds 1 MiB limit"),
        });
    }

    let mut content = String::new();
    Read::by_ref(&mut file)
        .take(MAX_POLICY_FILE_BYTES.saturating_add(1))
        .read_to_string(&mut content)
        .map_err(|source| PolicyFsError::Io {
            path: path.to_path_buf(),
            source,
        })?;

    let parsed = if allow_defaults {
        parse_policy_toml(&content)
    } else {
        parse_policy_toml_fragment(&content)
    };
    parsed.map_err(|source| PolicyFsError::Parse {
        path: path.to_path_buf(),
        source,
    })
}

/// Loads all `*.toml` files in `dir` in deterministic alphanumeric order and merges them.
pub fn load_policy_dir(dir: &Path, opts: PolicyLoadOptions) -> Result<Policy, PolicyFsError> {
    let dir_meta = fs::symlink_metadata(dir).map_err(|source| PolicyFsError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    if !dir_meta.is_dir() {
        return Err(PolicyFsError::InsecurePermissions {
            path: dir.to_path_buf(),
            detail: String::from("expected a directory"),
        });
    }
    if opts.check_permissions {
        if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
            validate_parent_dir(parent, opts.require_root_owned)?;
        }
        validate_dir_metadata(dir, &dir_meta, opts.require_root_owned)?;
    }

    let mut files: Vec<PathBuf> = Vec::new();
    let entries = fs::read_dir(dir).map_err(|source| PolicyFsError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| PolicyFsError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) == Some("toml") {
            files.push(p);
        }
    }
    files.sort();

    let mut iter = files.into_iter();
    let Some(first) = iter.next() else {
        return Ok(Policy::default());
    };
    let base = load_policy_file_inner(&first, opts, true)?;
    let mut fragments = Vec::new();
    for p in iter {
        fragments.push(load_policy_file_inner(&p, opts, false)?);
    }
    merge_policies(base, fragments).map_err(|source| PolicyFsError::Parse {
        path: dir.to_path_buf(),
        source,
    })
}

/// Writes `content` atomically to `dest` with strict `0o600` mode (temp file + `sync_all` + `rename`).
pub fn write_policy_atomic(dest: &Path, content: &str) -> Result<(), PolicyFsError> {
    let parent = dest.parent().ok_or_else(|| PolicyFsError::InsecurePermissions {
        path: dest.to_path_buf(),
        detail: String::from("destination has no parent directory"),
    })?;
    let file_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| PolicyFsError::InsecurePermissions {
            path: dest.to_path_buf(),
            detail: String::from("invalid destination filename"),
        })?;

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
    let mut tmp: File = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW | O_CLOEXEC)
        .open(&tmp_path)
        .map_err(|source| PolicyFsError::Io {
            path: tmp_path.clone(),
            source,
        })?;

    let write_res = (|| -> Result<(), std::io::Error> {
        tmp.set_permissions(fs::Permissions::from_mode(0o600))?;
        tmp.write_all(content.as_bytes())?;
        tmp.sync_all()?;
        Ok(())
    })();

    if let Err(source) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(PolicyFsError::Io {
            path: tmp_path,
            source,
        });
    }

    drop(tmp);

    fs::rename(&tmp_path, dest).map_err(|source| {
        let _ = fs::remove_file(&tmp_path);
        PolicyFsError::Io {
            path: dest.to_path_buf(),
            source,
        }
    })?;

    // Persist the rename itself. Best-effort: losing it on a crash only means the
    // rule is missing after reboot, which fails closed (the device stays blocked).
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Filename used when appending permanent GUI-approved rules into a policy drop-in directory.
pub const GUI_DROPIN_FILENAME: &str = "90-gui-allowed.toml";

/// Atomically appends a permanent `PolicyRule` to either a drop-in directory
/// (`<dir>/90-gui-allowed.toml`) or a single `policy.toml` file, preserving strict `0600`
/// permissions and verifying the reloaded policy cleanly parses and merges.
pub fn append_permanent_rule(
    policy_path: &Path,
    opts: PolicyLoadOptions,
    rule: PolicyRule,
) -> Result<(Policy, String), PolicyFsError> {
    append_rule(policy_path, opts, PermanentRule::Usb(rule))
}

/// Same as [`append_permanent_rule`], for a `[[thunderbolt_rules]]` entry.
pub fn append_permanent_thunderbolt_rule(
    policy_path: &Path,
    opts: PolicyLoadOptions,
    rule: ThunderboltRule,
) -> Result<(Policy, String), PolicyFsError> {
    append_rule(policy_path, opts, PermanentRule::Thunderbolt(rule))
}

enum PermanentRule {
    Usb(PolicyRule),
    Thunderbolt(ThunderboltRule),
}

impl PermanentRule {
    fn id_mut(&mut self) -> &mut String {
        match self {
            Self::Usb(r) => &mut r.id,
            Self::Thunderbolt(r) => &mut r.id,
        }
    }

    fn push_into(self, policy: &mut Policy) {
        match self {
            Self::Usb(r) => policy.rules.push(r),
            Self::Thunderbolt(r) => policy.thunderbolt.rules.push(r),
        }
    }
}

fn append_rule(
    policy_path: &Path,
    opts: PolicyLoadOptions,
    mut rule: PermanentRule,
) -> Result<(Policy, String), PolicyFsError> {
    let meta = fs::symlink_metadata(policy_path).map_err(|source| PolicyFsError::Io {
        path: policy_path.to_path_buf(),
        source,
    })?;
    if meta.file_type().is_symlink() {
        return Err(PolicyFsError::InsecurePermissions {
            path: policy_path.to_path_buf(),
            detail: String::from("policy path must not be a symlink"),
        });
    }

    let existing_merged = load_policy_path(policy_path, opts)?;
    let base_id = rule.id_mut().clone();
    let mut suffix = 1u32;
    let taken = |id: &str| {
        existing_merged.rules.iter().any(|r| r.id == id)
            || existing_merged.thunderbolt.rules.iter().any(|r| r.id == id)
    };
    while taken(rule.id_mut()) {
        *rule.id_mut() = format!("{base_id}-{suffix}");
        suffix = suffix.saturating_add(1);
    }
    let assigned_id = rule.id_mut().clone();

    if meta.is_dir() {
        let dropin_path = policy_path.join(GUI_DROPIN_FILENAME);
        // Keep every rule already in the drop-in, including Thunderbolt rules.
        let mut dropin = if dropin_path.exists() {
            load_policy_file(&dropin_path, opts)?
        } else {
            Policy::default()
        };
        rule.push_into(&mut dropin);
        let rendered = render_rules_fragment_toml(&dropin.rules, &dropin.thunderbolt.rules);
        write_policy_atomic(&dropin_path, &rendered)?;
        let reloaded = load_policy_dir(policy_path, opts)?;
        Ok((reloaded, assigned_id))
    } else {
        let mut updated = existing_merged;
        rule.push_into(&mut updated);
        let rendered = render_policy_toml(&updated);
        write_policy_atomic(policy_path, &rendered)?;
        let reloaded = load_policy_file(policy_path, opts)?;
        Ok((reloaded, assigned_id))
    }
}

fn validate_file_metadata(
    path: &Path,
    meta: &fs::Metadata,
    require_root_owned: bool,
) -> Result<(), PolicyFsError> {
    if require_root_owned && meta.uid() != 0 {
        return Err(PolicyFsError::InsecurePermissions {
            path: path.to_path_buf(),
            detail: format!("must be owned by uid 0 (found uid {})", meta.uid()),
        });
    }
    let perm = meta.mode() & 0o7777;
    if perm != 0o600 && perm != 0o400 {
        return Err(PolicyFsError::InsecurePermissions {
            path: path.to_path_buf(),
            detail: format!("mode must be 0600 or 0400 (found {perm:04o})"),
        });
    }
    Ok(())
}

fn validate_dir_metadata(
    path: &Path,
    meta: &fs::Metadata,
    require_root_owned: bool,
) -> Result<(), PolicyFsError> {
    if require_root_owned && meta.uid() != 0 {
        return Err(PolicyFsError::InsecurePermissions {
            path: path.to_path_buf(),
            detail: format!("directory must be owned by uid 0 (found uid {})", meta.uid()),
        });
    }
    let perm = meta.mode() & 0o7777;
    if (perm & 0o0022) != 0 {
        return Err(PolicyFsError::InsecurePermissions {
            path: path.to_path_buf(),
            detail: format!(
                "directory must not be group/world writable (found {perm:04o})"
            ),
        });
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("usbguard-rs-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    #[test]
    fn rejects_world_readable_and_group_writable_and_symlinks() {
        let dir = temp_dir("perms");
        let file = dir.join("policy.toml");
        write_policy_atomic(&file, "version = 1\n").unwrap();

        let opts = PolicyLoadOptions {
            check_permissions: true,
            require_root_owned: false,
        };
        // 0600 passes
        assert!(load_policy_path(&file, opts).is_ok());

        // 0620 (C++ umask 0047 bug!) MUST be rejected
        fs::set_permissions(&file, fs::Permissions::from_mode(0o620)).unwrap();
        assert!(matches!(
            load_policy_path(&file, opts),
            Err(PolicyFsError::InsecurePermissions { .. })
        ));

        // 0644 MUST be rejected
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            load_policy_path(&file, opts),
            Err(PolicyFsError::InsecurePermissions { .. })
        ));

        // Symlink MUST be rejected even when target is 0600
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.join("link.toml");
        symlink(&file, &link).unwrap();
        assert!(matches!(
            load_policy_path(&link, opts),
            Err(PolicyFsError::InsecurePermissions { .. })
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn loads_and_merges_sorted_policy_dir() {
        let dir = temp_dir("dirmerge");
        write_policy_atomic(
            &dir.join("10-base.toml"),
            "version = 1\n[[rules]]\nid = \"r1\"\naction = \"allow\"\nvendor_id = \"1050\"\n",
        )
        .unwrap();
        write_policy_atomic(
            &dir.join("20-extra.toml"),
            "version = 1\n[[rules]]\nid = \"r2\"\naction = \"reject\"\nvendor_id = \"dead\"\n",
        )
        .unwrap();

        let opts = PolicyLoadOptions {
            check_permissions: true,
            require_root_owned: false,
        };
        let policy = load_policy_path(&dir, opts).unwrap();
        assert_eq!(policy.rules.len(), 2);
        assert_eq!(policy.rules.first().unwrap().id, "r1");
        assert_eq!(policy.rules.get(1).unwrap().id, "r2");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn appends_permanent_rule_to_dropin_dir_and_single_file() {
        use usbguard_core::policy::{Action, PolicyRule};

        let opts = PolicyLoadOptions {
            check_permissions: true,
            require_root_owned: false,
        };
        let make_rule = |id: &str| PolicyRule {
            id: id.to_owned(),
            action: Action::Allow,
            device_id: None,
            name: Some(String::from("YubiKey")),
            serial: None,
            hash: None,
            parent_hash: None,
            via_port: None,
            connect_type: None,
            interfaces: None,
            allow_interfaces: None,
        };

        // 1. Drop-in directory mode writes 90-gui-allowed.toml
        let dir = temp_dir("perm_dir");
        write_policy_atomic(&dir.join("10-base.toml"), "version = 1\n[defaults]\nimplicit_action = \"block\"\n").unwrap();
        let (pol1, id1) = append_permanent_rule(&dir, opts, make_rule("allow-gui-test")).unwrap();
        assert_eq!(id1, "allow-gui-test");
        assert_eq!(pol1.rules.len(), 1);
        assert!(dir.join(GUI_DROPIN_FILENAME).exists());

        // Appending duplicate base id deduplicates cleanly
        let (pol2, id2) = append_permanent_rule(&dir, opts, make_rule("allow-gui-test")).unwrap();
        assert_eq!(id2, "allow-gui-test-1");
        assert_eq!(pol2.rules.len(), 2);
        let _ = fs::remove_dir_all(&dir);

        // 2. Single file mode appends in-place atomically
        let dir2 = temp_dir("perm_file");
        let file = dir2.join("policy.toml");
        write_policy_atomic(&file, "version = 1\n[defaults]\nimplicit_action = \"block\"\n").unwrap();
        let (pol3, id3) = append_permanent_rule(&file, opts, make_rule("allow-gui-single")).unwrap();
        assert_eq!(id3, "allow-gui-single");
        assert_eq!(pol3.rules.len(), 1);
        let _ = fs::remove_dir_all(&dir2);
    }

    #[test]
    fn appends_permanent_thunderbolt_rule_with_unique_id_across_kinds() {
        use usbguard_core::policy::Action;
        use usbguard_core::thunderbolt::KeyMode;

        let opts = PolicyLoadOptions {
            check_permissions: true,
            require_root_owned: false,
        };
        let dir = temp_dir("perm_tb_rule");
        write_policy_atomic(
            &dir.join("10-base.toml"),
            "version = 1\n[[rules]]\nid = \"allow-gui-tb\"\naction = \"block\"\n",
        )
        .unwrap();
        let rule = ThunderboltRule {
            id: String::from("allow-gui-tb"),
            action: Action::Allow,
            unique_id: Some(String::from("d4030000-0080-7708-2297-b11c0a20b021")),
            vendor_id: Some(0x0108),
            device_id: None,
            vendor_name: None,
            device_name: None,
            key: KeyMode::Required,
        };
        let (pol, id) = append_permanent_thunderbolt_rule(&dir, opts, rule).unwrap();
        assert_eq!(id, "allow-gui-tb-1", "the USB rule already uses the base id");
        assert_eq!(pol.thunderbolt.rules.len(), 1);
        assert_eq!(pol.rules.len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Appending a USB rule must never drop `[thunderbolt]` settings or
    /// `[[thunderbolt_rules]]`, neither in a single file nor in the GUI drop-in.
    #[test]
    fn permanent_rule_append_preserves_thunderbolt_policy() {
        use usbguard_core::policy::{Action, PolicyRule, PresentAction};

        let opts = PolicyLoadOptions {
            check_permissions: true,
            require_root_owned: false,
        };
        let rule = |id: &str| PolicyRule {
            id: id.to_owned(),
            action: Action::Block,
            device_id: None,
            name: Some(String::from("x")),
            serial: None,
            hash: None,
            parent_hash: None,
            via_port: None,
            connect_type: None,
            interfaces: None,
            allow_interfaces: None,
        };
        let tb = "version = 1\n[thunderbolt]\npresent_device_action = \"keep\"\n\
[[thunderbolt_rules]]\nid = \"dock\"\naction = \"allow\"\n\
unique_id = \"d4030000-0080-7708-2297-b11c0a20b021\"\n";

        let dir = temp_dir("perm_tb_file");
        let file = dir.join("policy.toml");
        write_policy_atomic(&file, tb).unwrap();
        let (pol, _) = append_permanent_rule(&file, opts, rule("usb-a")).unwrap();
        assert_eq!(pol.thunderbolt.rules.len(), 1);
        assert_eq!(pol.thunderbolt.defaults.present_device_action, PresentAction::Keep);
        let _ = fs::remove_dir_all(&dir);

        let dir = temp_dir("perm_tb_dir");
        write_policy_atomic(&dir.join("10-base.toml"), "version = 1\n").unwrap();
        let gui = "version = 1\n[[thunderbolt_rules]]\nid = \"gui-dock\"\naction = \"allow\"\n\
unique_id = \"d4030000-0080-7708-2297-b11c0a20b021\"\n";
        write_policy_atomic(&dir.join(GUI_DROPIN_FILENAME), gui).unwrap();
        let (pol, _) = append_permanent_rule(&dir, opts, rule("usb-b")).unwrap();
        assert_eq!(pol.rules.len(), 1);
        assert_eq!(pol.thunderbolt.rules.len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }
}
