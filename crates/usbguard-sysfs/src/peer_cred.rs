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
            let count = (byte_len as usize).checked_div(size_of::<u32>()).unwrap_or(0);
            groups.truncate(count);
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(ERANGE) {
            let needed = (byte_len as usize).checked_div(size_of::<u32>()).unwrap_or(0);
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
