//! Varlink Unix domain socket control plane (`org.usbguardrs.Manager`).
//!
//! Security properties:
//! - Authenticates every peer via kernel `SO_PEERCRED` + `SO_PEERGROUPS`.
//! - Fail-closed ACL: only `uid == 0` is permitted unless explicit UIDs/GIDs are configured.
//! - Enforces 64 KiB frame limit and 5-second read/write timeouts per connection.
//! - Attributes every mutation (`SetTemporaryOverride`, `ReloadPolicy`) to the peer's real UID/GID/PID.

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::time::{Duration, Instant};

use usbguard_core::hash::DeviceHash;
use usbguard_core::varlink::{
    MAX_VARLINK_MESSAGE_BYTES, VarlinkMethod, encode_devices_json, encode_error_response,
    encode_ok_response, encode_rules_json, parse_request, push_json_str,
};
use usbguard_sysfs::SysFsBackend;
use usbguard_sysfs::peer_cred::{PeerCredentials, get_peer_credentials};
use usbguard_sysfs::policy_fs::{PolicyLoadOptions, load_policy_path};

use crate::reconciler::Reconciler;

/// Fail-closed Varlink peer ACL (root `uid == 0` is always allowed; empty lists deny non-root).
#[derive(Debug, Clone, Default)]
pub struct VarlinkAcl {
    pub read_uids: Vec<u32>,
    pub read_gids: Vec<u32>,
    pub modify_uids: Vec<u32>,
    pub modify_gids: Vec<u32>,
}

impl VarlinkAcl {
    #[must_use]
    pub fn can_read(&self, creds: &PeerCredentials) -> bool {
        creds.is_authorized(&self.read_uids, &self.read_gids)
            || creds.is_authorized(&self.modify_uids, &self.modify_gids)
    }

    #[must_use]
    pub fn can_modify(&self, creds: &PeerCredentials) -> bool {
        creds.is_authorized(&self.modify_uids, &self.modify_gids)
    }
}

/// Total wall-clock budget for one client to send its request and receive the reply.
const CLIENT_DEADLINE: Duration = Duration::from_secs(5);

/// Maximum number of (most recent) audit records returned by `GetAuditLog`.
pub const MAX_AUDIT_RECORDS_PER_RESPONSE: usize = 256;

/// Binds a Unix socket at `path` with mode `0o666`; access control is enforced per peer
/// via kernel `SO_PEERCRED`/`SO_PEERGROUPS` before any request bytes are read.
///
/// Hardening against path races:
/// - The parent directory must be owned by root or by the daemon's own UID, and must
///   not be group/world-writable unless it has the sticky bit (as `/tmp` does), so no
///   other user can swap the socket for a symlink between `bind()` and `chmod()`.
/// - An existing entry at `path` is only removed if it is a socket; anything else
///   (regular file, symlink, directory) is refused rather than deleted.
pub fn bind_varlink_socket(path: &Path) -> Result<UnixListener, std::io::Error> {
    use std::io::{Error, ErrorKind};
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent_meta = fs::metadata(parent)?;
    let self_uid = fs::metadata("/proc/self").map(|m| m.uid()).unwrap_or(0);
    if parent_meta.uid() != 0 && parent_meta.uid() != self_uid {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "varlink socket directory {} is owned by another user (uid {})",
                parent.display(),
                parent_meta.uid()
            ),
        ));
    }
    let mode = parent_meta.mode();
    let sticky = mode & 0o1000 != 0;
    if mode & 0o022 != 0 && !sticky {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "varlink socket directory {} is group/world-writable without the sticky bit",
                parent.display()
            ),
        ));
    }

    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => fs::remove_file(path)?,
        Ok(_) => {
            return Err(Error::new(
                ErrorKind::AlreadyExists,
                format!("{} exists and is not a socket; refusing to remove it", path.display()),
            ));
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }

    let listener = UnixListener::bind(path)?;
    // Re-verify the path is still our socket before chmod (chmod follows symlinks).
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_socket() {
        return Err(Error::other(format!(
            "{} was replaced after bind",
            path.display()
        )));
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o666))?;
    Ok(listener)
}

/// Handles a single framed Varlink request on `stream` and writes the NUL-terminated response.
pub fn handle_varlink_stream<B: SysFsBackend>(
    stream: &mut UnixStream,
    reconciler: &mut Reconciler<B>,
    acl: &VarlinkAcl,
    policy_path: &Path,
    load_opts: PolicyLoadOptions,
    now: Instant,
) -> Result<(), std::io::Error> {
    let start = Instant::now();
    let deadline = start.checked_add(CLIENT_DEADLINE).unwrap_or(start);
    stream.set_read_timeout(Some(CLIENT_DEADLINE))?;
    stream.set_write_timeout(Some(CLIENT_DEADLINE))?;

    // Authenticate BEFORE reading any request bytes: unauthorized peers are dropped
    // immediately and can never occupy the (single-threaded) event loop.
    let creds = match get_peer_credentials(stream) {
        Ok(c) => c,
        Err(e) => {
            let resp = encode_error_response("org.usbguardrs.AuthError", &e.to_string());
            stream.write_all(&resp)?;
            return Ok(());
        }
    };
    if !acl.can_read(&creds) {
        let resp = encode_error_response("org.usbguardrs.PermissionDenied", "access denied");
        let _ = stream.write_all(&resp);
        return Ok(());
    }

    let raw = match read_nul_framed_until(stream, deadline) {
        Ok(bytes) => bytes,
        Err(msg) => {
            let resp = encode_error_response("org.varlink.service.InvalidParameter", &msg);
            stream.write_all(&resp)?;
            return Ok(());
        }
    };

    let method = match parse_request(&raw) {
        Ok(m) => m,
        Err(e) => {
            let resp = encode_error_response("org.varlink.service.InvalidParameter", &e.to_string());
            stream.write_all(&resp)?;
            return Ok(());
        }
    };

    let resp = dispatch_varlink(&method, &creds, reconciler, acl, policy_path, load_opts, now);
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "varlink client deadline exceeded",
        ));
    }
    stream.set_write_timeout(Some(remaining))?;
    stream.write_all(&resp)?;
    stream.flush()
}

/// Pure dispatch of a parsed `VarlinkMethod` against `Reconciler`, enforcing `VarlinkAcl`.
#[must_use]
pub fn dispatch_varlink<B: SysFsBackend>(
    method: &VarlinkMethod,
    creds: &PeerCredentials,
    reconciler: &mut Reconciler<B>,
    acl: &VarlinkAcl,
    policy_path: &Path,
    load_opts: PolicyLoadOptions,
    now: Instant,
) -> Vec<u8> {
    match method {
        VarlinkMethod::ListDevices => {
            if !acl.can_read(creds) {
                return encode_error_response("org.usbguardrs.PermissionDenied", "read access denied");
            }
            let Ok(devices) = reconciler.snapshot_devices() else {
                return encode_error_response("org.usbguardrs.SysFsError", "failed to list devices");
            };
            encode_ok_response(&encode_devices_json(&devices))
        }
        VarlinkMethod::ListRules => {
            if !acl.can_read(creds) {
                return encode_error_response("org.usbguardrs.PermissionDenied", "read access denied");
            }
            encode_ok_response(&encode_rules_json(&reconciler.policy().rules))
        }
        VarlinkMethod::GetAuditLog => {
            if !acl.can_read(creds) {
                return encode_error_response("org.usbguardrs.PermissionDenied", "read access denied");
            }
            let mut arr = String::from("{\"records\":[");
            let all = reconciler.audit_log();
            let recent = all
                .get(all.len().saturating_sub(MAX_AUDIT_RECORDS_PER_RESPONSE)..)
                .unwrap_or(&[]);
            for (idx, rec) in recent.iter().enumerate() {
                if idx > 0 {
                    arr.push(',');
                }
                arr.push_str(&rec.to_json_line());
            }
            arr.push_str("]}");
            encode_ok_response(&arr)
        }
        VarlinkMethod::ReloadPolicy => {
            if !acl.can_modify(creds) {
                return encode_error_response(
                    "org.usbguardrs.PermissionDenied",
                    "modify access denied",
                );
            }
            match load_policy_path(policy_path, load_opts) {
                Ok(new_policy) => {
                    let count = new_policy.rules.len();
                    match reconciler.reload_policy(new_policy, creds.identity, now) {
                        Ok(()) => encode_ok_response(&format!("{{\"rule_count\":{count}}}")),
                        Err(e) => encode_error_response("org.usbguardrs.SysFsError", &e.to_string()),
                    }
                }
                Err(e) => encode_error_response("org.usbguardrs.PolicyError", &e.to_string()),
            }
        }
        VarlinkMethod::SetTemporaryOverride {
            hash,
            action,
            ttl_secs,
            reason,
        } => {
            if !acl.can_modify(creds) {
                return encode_error_response(
                    "org.usbguardrs.PermissionDenied",
                    "modify access denied",
                );
            }
            let parsed_hash = match DeviceHash::parse(hash) {
                Ok(h) => h,
                Err(e) => {
                    return encode_error_response(
                        "org.varlink.service.InvalidParameter",
                        &e.to_string(),
                    );
                }
            };
            match reconciler.set_temporary_override(
                creds.identity,
                parsed_hash,
                *action,
                Duration::from_secs(*ttl_secs),
                reason.clone(),
                now,
            ) {
                Ok(()) => encode_ok_response("{\"applied\":true}"),
                Err(e) => encode_error_response("org.usbguardrs.SysFsError", &e.to_string()),
            }
        }
        VarlinkMethod::AllowDevicePermanently { hash, include_port } => {
            if !acl.can_modify(creds) {
                return encode_error_response(
                    "org.usbguardrs.PermissionDenied",
                    "modify access denied",
                );
            }
            let parsed_hash = match DeviceHash::parse(hash) {
                Ok(h) => h,
                Err(e) => {
                    return encode_error_response(
                        "org.varlink.service.InvalidParameter",
                        &e.to_string(),
                    );
                }
            };
            match reconciler.allow_device_permanently(
                creds.identity,
                parsed_hash,
                *include_port,
                policy_path,
                load_opts,
                now,
            ) {
                Ok(rule_id) => {
                    let mut out = String::from("{\"rule_id\":");
                    push_json_str(&mut out, &rule_id);
                    out.push('}');
                    encode_ok_response(&out)
                }
                Err(e) => encode_error_response("org.usbguardrs.PolicyError", &e),
            }
        }
    }
}

#[cfg(test)]
fn read_nul_framed(stream: &mut UnixStream) -> Result<Vec<u8>, String> {
    let now = Instant::now();
    read_nul_framed_until(stream, now.checked_add(CLIENT_DEADLINE).unwrap_or(now))
}

/// Reads one NUL-terminated frame, enforcing a TOTAL deadline across all reads
/// (a per-`read()` timeout alone lets a client trickle one byte every few seconds
/// and hold the connection for days).
fn read_nul_framed_until(stream: &mut UnixStream, deadline: Instant) -> Result<Vec<u8>, String> {
    let mut buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(String::from("varlink client deadline exceeded"));
        }
        stream
            .set_read_timeout(Some(remaining))
            .map_err(|e| format!("set_read_timeout failed: {e}"))?;
        let n = stream
            .read(&mut byte)
            .map_err(|e| format!("read failed: {e}"))?;
        if n == 0 {
            return Err(String::from("unexpected EOF before NUL terminator"));
        }
        if byte[0] == 0 {
            return Ok(buf);
        }
        if buf.len() >= MAX_VARLINK_MESSAGE_BYTES {
            return Err(String::from("Varlink message exceeded 64 KiB limit"));
        }
        buf.push(byte[0]);
    }
}

/// Runs a truly non-blocking asynchronous Varlink Unix domain socket server on the
/// single-threaded Tokio runtime, sharing `reconciler` cleanly with the D-Bus service.
///
/// Each accepted client gets an independent async task with a 5-second I/O timeout,
/// 64 KiB frame cap, and global cap of 64 concurrent connections so slow clients can
/// never stall USB reconciliation or exhaust FDs.
#[cfg(feature = "desktop")]
pub async fn run_async_varlink<B: SysFsBackend + Send + 'static>(
    socket_path: &Path,
    reconciler: std::sync::Arc<std::sync::Mutex<Reconciler<B>>>,
    acl: VarlinkAcl,
    policy_path: std::path::PathBuf,
    load_opts: PolicyLoadOptions,
) -> Result<(), std::io::Error> {
    use std::os::fd::AsRawFd;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use usbguard_sysfs::peer_cred::get_peer_credentials_fd;

    const MAX_CONCURRENT_CLIENTS: usize = 64;
    let active = Arc::new(AtomicUsize::new(0));

    let std_listener = bind_varlink_socket(socket_path)?;
    std_listener.set_nonblocking(true)?;
    let listener = tokio::net::UnixListener::from_std(std_listener)?;

    loop {
        let (mut stream, _) = listener.accept().await?;
        // Authenticate before taking a connection slot, so unauthorized local users
        // cannot exhaust the slots and lock legitimate clients out.
        let creds = match get_peer_credentials_fd(stream.as_raw_fd()) {
            Ok(c) if acl.can_read(&c) => c,
            Ok(_) => {
                let resp = encode_error_response("org.usbguardrs.PermissionDenied", "access denied");
                let _ = tokio::time::timeout(Duration::from_secs(1), stream.write_all(&resp)).await;
                continue;
            }
            Err(e) => {
                let resp = encode_error_response("org.usbguardrs.AuthError", &e.to_string());
                let _ = tokio::time::timeout(Duration::from_secs(1), stream.write_all(&resp)).await;
                continue;
            }
        };
        if active.fetch_add(1, Ordering::AcqRel) >= MAX_CONCURRENT_CLIENTS {
            active.fetch_sub(1, Ordering::AcqRel);
            let resp = encode_error_response("org.usbguardrs.Busy", "too many concurrent clients");
            let _ = tokio::time::timeout(Duration::from_secs(1), stream.write_all(&resp)).await;
            continue;
        }

        let reconciler = Arc::clone(&reconciler);
        let active_cl = Arc::clone(&active);
        let acl = acl.clone();
        let policy_path = policy_path.clone();

        tokio::task::spawn(async move {
            let io_result = tokio::time::timeout(CLIENT_DEADLINE, async {
                let mut buf = Vec::with_capacity(256);
                let mut byte = [0u8; 1];
                loop {
                    match stream.read(&mut byte).await {
                        Ok(0) => {
                            let resp = encode_error_response(
                                "org.varlink.service.InvalidParameter",
                                "unexpected EOF before NUL terminator",
                            );
                            let _ = stream.write_all(&resp).await;
                            return;
                        }
                        Ok(_) if byte[0] == 0 => break,
                        Ok(_) => {
                            if buf.len() >= MAX_VARLINK_MESSAGE_BYTES {
                                let resp = encode_error_response(
                                    "org.varlink.service.InvalidParameter",
                                    "Varlink message exceeded 64 KiB limit",
                                );
                                let _ = stream.write_all(&resp).await;
                                return;
                            }
                            buf.push(byte[0]);
                        }
                        Err(_) => return,
                    }
                }

                let method = match parse_request(&buf) {
                    Ok(m) => m,
                    Err(e) => {
                        let resp = encode_error_response(
                            "org.varlink.service.InvalidParameter",
                            &e.to_string(),
                        );
                        let _ = stream.write_all(&resp).await;
                        return;
                    }
                };

                let resp = if let Ok(mut guard) = reconciler.lock() {
                    dispatch_varlink(
                        &method,
                        &creds,
                        &mut guard,
                        &acl,
                        &policy_path,
                        load_opts,
                        Instant::now(),
                    )
                } else {
                    encode_error_response("org.usbguardrs.InternalError", "state lock poisoned")
                };

                let _ = stream.write_all(&resp).await;
                let _ = stream.flush().await;
            })
            .await;
            let _ = io_result;
            active_cl.fetch_sub(1, Ordering::AcqRel);
        });
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use usbguard_core::audit::PeerIdentity;
    use usbguard_core::policy::Policy;
    use usbguard_core::varlink::encode_request;
    use usbguard_sysfs::mock::MockSysFs;

    #[test]
    fn varlink_roundtrip_enforces_acl_and_serves_list_rules() {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        let peer_creds = get_peer_credentials(&server).unwrap();

        let actor = PeerIdentity {
            uid: 0,
            gid: 0,
            pid: 1,
        };
        let mut reconciler = Reconciler::new(MockSysFs::new(), Policy::default(), actor, false);

        // 1. Default empty ACL denies non-root peer (unless test runs as root)
        if peer_creds.identity.uid != 0 {
            let deny_acl = VarlinkAcl::default();
            client.write_all(&encode_request(&VarlinkMethod::ListRules)).unwrap();
            handle_varlink_stream(
                &mut server,
                &mut reconciler,
                &deny_acl,
                Path::new("/nonexistent"),
                PolicyLoadOptions::default(),
                Instant::now(),
            )
            .unwrap();
            let resp = read_nul_framed(&mut client).unwrap();
            let text = String::from_utf8(resp).unwrap();
            assert!(text.contains("PermissionDenied"), "got: {text}");
        }

        // 2. Granting peer's UID read access succeeds on ListRules
        let allow_acl = VarlinkAcl {
            read_uids: vec![peer_creds.identity.uid],
            ..VarlinkAcl::default()
        };
        client.write_all(&encode_request(&VarlinkMethod::ListRules)).unwrap();
        handle_varlink_stream(
            &mut server,
            &mut reconciler,
            &allow_acl,
            Path::new("/nonexistent"),
            PolicyLoadOptions::default(),
            Instant::now(),
        )
        .unwrap();
        let resp = read_nul_framed(&mut client).unwrap();
        let text = String::from_utf8(resp).unwrap();
        assert!(text.contains(r#""rules":[]"#), "got: {text}");
    }

    #[test]
    fn unauthorized_peer_is_rejected_before_any_request_bytes_are_read() {
        let (_client, mut server) = UnixStream::pair().unwrap();
        let peer_creds = get_peer_credentials(&server).unwrap();
        if peer_creds.identity.uid == 0 {
            return; // root is always authorized; nothing to check
        }
        let actor = PeerIdentity { uid: 0, gid: 0, pid: 1 };
        let mut reconciler = Reconciler::new(MockSysFs::new(), Policy::default(), actor, false);
        // The client never sends anything: an unauthorized peer must not be able to
        // hold the handler for the read timeout.
        let started = Instant::now();
        handle_varlink_stream(
            &mut server,
            &mut reconciler,
            &VarlinkAcl::default(),
            Path::new("/nonexistent"),
            PolicyLoadOptions::default(),
            Instant::now(),
        )
        .unwrap();
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn trickling_client_is_cut_off_by_total_deadline() {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        let writer = std::thread::spawn(move || {
            for _ in 0..40 {
                if client.write_all(b"{").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(250));
            }
        });
        let started = Instant::now();
        let res = read_nul_framed_until(&mut server, Instant::now() + Duration::from_secs(1));
        assert!(res.is_err());
        assert!(started.elapsed() < Duration::from_secs(3), "deadline not enforced");
        drop(server);
        let _ = writer.join();
    }
}
