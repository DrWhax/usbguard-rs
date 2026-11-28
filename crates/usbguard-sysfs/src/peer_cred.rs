//! Kernel-authenticated Unix domain socket peer credentials (`SO_PEERCRED` + `SO_PEERGROUPS`).
//!
//! Unlike C++ USBGuard (which looked up `/etc/group` via `getgrgid_r` with a fixed 4 KB
//! buffer and ignored process `setgroups`), Linux `SO_PEERGROUPS` returns the peer
//! process's *actual* kernel supplementary groups directly from the socket.

use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;

use usbguard_core::audit::PeerIdentity;

use crate::SysFsError;

/// Authenticated peer credentials + actual supplementary GIDs of a connected Unix socket client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerCredentials {
    pub identity: PeerIdentity,
    pub supplementary_gids: Vec<u32>,
}

impl PeerCredentials {
    /// Checks whether the peer is root (`uid == 0`) or holds any GID in `allowed_gids`
    /// (as either its primary `gid` or an active kernel supplementary group).
    #[must_use]
    pub fn is_authorized(&self, allowed_uids: &[u32], allowed_gids: &[u32]) -> bool {
        if self.identity.uid == 0 || allowed_uids.contains(&self.identity.uid) {
            return true;
        }
        if allowed_gids.contains(&self.identity.gid) {
            return true;
        }
        self.supplementary_gids
            .iter()
            .any(|g| allowed_gids.contains(g))
    }
}

pub fn get_peer_credentials(stream: &UnixStream) -> Result<PeerCredentials, SysFsError> {
    get_peer_credentials_fd(stream.as_raw_fd())
}

#[cfg(target_os = "linux")]
pub fn get_peer_credentials_fd(fd: RawFd) -> Result<PeerCredentials, SysFsError> {
    use std::ffi::c_int;

    const SOL_SOCKET: c_int = 1;
    const SO_PEERCRED: c_int = 17;
    const SO_PEERGROUPS: c_int = 59;
    const ERANGE: c_int = 34;

    #[repr(C)]
    struct UCred {
        pid: i32,
        uid: u32,
        gid: u32,
    }

    unsafe extern "C" {
        fn getsockopt(
            fd: c_int,
            level: c_int,
            optname: c_int,
            optval: *mut core::ffi::c_void,
            optlen: *mut u32,
        ) -> c_int;
    }

    let mut cred = UCred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = size_of::<UCred>() as u32;
    // SAFETY: `cred` and `len` are valid stack pointers matching Linux `SO_PEERCRED`.
    let rc = unsafe { getsockopt(fd, SOL_SOCKET, SO_PEERCRED, (&raw mut cred).cast(), &raw mut len) };
    if rc != 0 {
        return Err(SysFsError::Io(format!(
            "getsockopt(SO_PEERCRED) failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    // Dynamically grow buffer for `SO_PEERGROUPS` (Linux 4.13+); avoids fixed 4 KB ERANGE truncation.
    let mut groups: Vec<u32> = vec![0u32; 32];
    loop {
        let mut byte_len = (groups.len().saturating_mul(size_of::<u32>())) as u32;
        // SAFETY: `groups` buffer holds `byte_len` writable bytes.
        let grc = unsafe {
            getsockopt(
                fd,
                SOL_SOCKET,
                SO_PEERGROUPS,
                groups.as_mut_ptr().cast(),
                &raw mut byte_len,
            )
        };
        if grc == 0 {
            let count = (byte_len as usize) / size_of::<u32>();
            groups.truncate(count);
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(ERANGE) {
            let needed = (byte_len as usize) / size_of::<u32>();
            if needed > 65_536 {
                return Err(SysFsError::Io(String::from("SO_PEERGROUPS too large")));
            }
            groups.resize(needed.max(groups.len().saturating_mul(2)), 0);
        } else {
            // Older kernels without SO_PEERGROUPS fall back to empty supplementary list.
            groups.clear();
            break;
        }
    }

    Ok(PeerCredentials {
        identity: PeerIdentity {
            uid: cred.uid,
            gid: cred.gid,
            pid: u32::try_from(cred.pid).unwrap_or(0),
        },
        supplementary_gids: groups,
    })
}

#[cfg(target_os = "macos")]
pub fn get_peer_credentials_fd(fd: RawFd) -> Result<PeerCredentials, SysFsError> {
    use std::ffi::c_int;

    const SOL_LOCAL: c_int = 0;
    const LOCAL_PEERCRED: c_int = 0x001;
    const LOCAL_PEERPID: c_int = 0x002;
    const NGROUPS: usize = 16;

    #[repr(C)]
    struct XuCred {
        cr_version: u32,
        cr_uid: u32,
        cr_ngroups: i16,
        cr_groups: [u32; NGROUPS],
    }

    unsafe extern "C" {
        fn getsockopt(
            fd: c_int,
            level: c_int,
            optname: c_int,
            optval: *mut core::ffi::c_void,
            optlen: *mut u32,
        ) -> c_int;
    }

    let mut xuc = XuCred {
        cr_version: 0,
        cr_uid: u32::MAX,
        cr_ngroups: 0,
        cr_groups: [0; NGROUPS],
    };
    let mut len = size_of::<XuCred>() as u32;
    // SAFETY: `xuc` matches macOS `struct xucred` for `LOCAL_PEERCRED`.
    let rc = unsafe {
        getsockopt(
            fd,
            SOL_LOCAL,
            LOCAL_PEERCRED,
            (&raw mut xuc).cast(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(SysFsError::Io(format!(
            "getsockopt(LOCAL_PEERCRED) failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    let mut pid: i32 = 0;
    let mut pid_len = size_of::<i32>() as u32;
    // SAFETY: `pid` is a valid stack `i32` for `LOCAL_PEERPID`.
    let _ = unsafe {
        getsockopt(
            fd,
            SOL_LOCAL,
            LOCAL_PEERPID,
            (&raw mut pid).cast(),
            &raw mut pid_len,
        )
    };

    let ngroups = usize::try_from(xuc.cr_ngroups).unwrap_or(0).min(NGROUPS);
    let primary_gid = xuc.cr_groups.first().copied().unwrap_or(u32::MAX);
    let supplementary_gids = xuc
        .cr_groups
        .get(1..ngroups)
        .map(<[u32]>::to_vec)
        .unwrap_or_default();

    Ok(PeerCredentials {
        identity: PeerIdentity {
            uid: xuc.cr_uid,
            gid: primary_gid,
            pid: u32::try_from(pid).unwrap_or(0),
        },
        supplementary_gids,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn extracts_kernel_peer_credentials_from_unix_socketpair() {
        let (a, _b) = UnixStream::pair().unwrap();
        let creds = get_peer_credentials(&a).unwrap();
        assert!(creds.is_authorized(&[creds.identity.uid], &[]));
        assert!(creds.is_authorized(&[], &[creds.identity.gid]));
    }
}
