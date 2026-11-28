//! Varlink Unix domain socket control plane (`org.usbguardrs.Manager`).
//!
//! Security properties:
//! - Authenticates every peer via kernel `SO_PEERCRED` + `SO_PEERGROUPS` (or macOS `LOCAL_PEERCRED`).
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
    MAX_VARLINK_MESSAGE_BYTES, VarlinkMethod, encode_error_response, encode_ok_response,
    parse_request, push_json_str,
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

/// Binds a Unix socket at `path` (removing any stale socket) with mode `0o660` (or `0o666` when
/// per-peer `SO_PEERCRED`/`SO_PEERGROUPS` enforces access control).
pub fn bind_varlink_socket(path: &Path) -> Result<UnixListener, std::io::Error> {
    if path.exists() {
        let _ = fs::remove_file(path);
    }
    let listener = UnixListener::bind(path)?;
    // Socket connects are gated by kernel `SO_PEERCRED` + `SO_PEERGROUPS` inside `handle_stream`.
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
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;

    let creds = match get_peer_credentials(stream) {
        Ok(c) => c,
        Err(e) => {
            let resp = encode_error_response("org.usbguardrs.AuthError", &e.to_string());
            stream.write_all(&resp)?;
            return Ok(());
        }
    };

    let raw = match read_nul_framed(stream) {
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
            let Ok(paths) = reconciler.backend().list_device_paths() else {
                return encode_error_response("org.usbguardrs.SysFsError", "failed to list devices");
            };
            let mut arr = String::from("{\"devices\":[");
            let mut first = true;
            for p in paths {
                if let Ok(d) = reconciler.backend().read_device(&p) {
                    if !first {
                        arr.push(',');
                    }
                    first = false;
                    arr.push_str("{\"sysfs_path\":");
                    push_json_str(&mut arr, &d.sysfs_path);
                    arr.push_str(",\"device_id\":");
                    push_json_str(&mut arr, &d.device_id.to_string());
                    arr.push_str(",\"name\":");
                    push_json_str(&mut arr, &d.name);
                    arr.push_str(",\"hash\":");
                    push_json_str(&mut arr, &d.hash.to_string());
                    arr.push_str(",\"authorized\":");
                    arr.push_str(if d.authorized { "true" } else { "false" });
                    arr.push('}');
                }
            }
            arr.push_str("]}");
            encode_ok_response(&arr)
        }
        VarlinkMethod::ListRules => {
            if !acl.can_read(creds) {
                return encode_error_response("org.usbguardrs.PermissionDenied", "read access denied");
            }
            let mut arr = String::from("{\"rules\":[");
            for (idx, rule) in reconciler.policy().rules.iter().enumerate() {
                if idx > 0 {
                    arr.push(',');
                }
                arr.push_str("{\"id\":");
                push_json_str(&mut arr, &rule.id);
                arr.push_str(",\"action\":");
                push_json_str(&mut arr, &format!("{:?}", rule.action));
                arr.push('}');
            }
            arr.push_str("]}");
            encode_ok_response(&arr)
        }
        VarlinkMethod::GetAuditLog => {
            if !acl.can_read(creds) {
                return encode_error_response("org.usbguardrs.PermissionDenied", "read access denied");
            }
            let mut arr = String::from("{\"records\":[");
            for (idx, rec) in reconciler.audit_log().iter().enumerate() {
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
    }
}

fn read_nul_framed(stream: &mut UnixStream) -> Result<Vec<u8>, String> {
    let mut buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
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

/// Runs an asynchronous Varlink Unix domain socket server on the single-threaded Tokio runtime,
/// sharing `reconciler` cleanly with the D-Bus service.
#[cfg(feature = "desktop")]
pub async fn run_async_varlink<B: SysFsBackend + Send + 'static>(
    socket_path: &Path,
    reconciler: std::sync::Arc<std::sync::Mutex<Reconciler<B>>>,
    acl: VarlinkAcl,
    policy_path: std::path::PathBuf,
    load_opts: PolicyLoadOptions,
) -> Result<(), std::io::Error> {
    let std_listener = bind_varlink_socket(socket_path)?;
    std_listener.set_nonblocking(true)?;
    let listener = tokio::net::UnixListener::from_std(std_listener)?;

    loop {
        let (stream, _) = listener.accept().await?;
        let std_stream = stream.into_std()?;
        std_stream.set_nonblocking(false)?;
        let reconciler = std::sync::Arc::clone(&reconciler);
        let acl = acl.clone();
        let policy_path = policy_path.clone();

        // Short-lived per-connection handler with 5s I/O timeout and 64 KiB cap.
        let mut std_stream = std_stream;
        if let Ok(mut guard) = reconciler.lock() {
            let _ = handle_varlink_stream(
                &mut std_stream,
                &mut guard,
                &acl,
                &policy_path,
                load_opts,
                Instant::now(),
            );
        }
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
}
