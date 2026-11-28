#![cfg(feature = "desktop")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

//! Integration test verifying that a stalled Varlink client does NOT block other clients
//! on the single-threaded Tokio runtime.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use usbguard_core::audit::PeerIdentity;
use usbguard_core::policy::Policy;
use usbguard_core::varlink::{VarlinkMethod, encode_request};
use usbguard_daemon::reconciler::Reconciler;
use usbguard_daemon::varlink_server::{VarlinkAcl, run_async_varlink};
use usbguard_sysfs::mock::MockSysFs;
use usbguard_sysfs::peer_cred::get_peer_credentials;
use usbguard_sysfs::policy_fs::PolicyLoadOptions;

#[test]
fn slow_varlink_client_does_not_block_concurrent_fast_client() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let sock_path = PathBuf::from(format!(
            "/tmp/usbguard-rs-async-vl-{}.sock",
            std::process::id()
        ));

        // Discover current UID via a socketpair so ACL permits this test process.
        let (p_a, _p_b) = std::os::unix::net::UnixStream::pair().unwrap();
        let my_uid = get_peer_credentials(&p_a).unwrap().identity.uid;

        let actor = PeerIdentity {
            uid: 0,
            gid: 0,
            pid: 1,
        };
        let reconciler = Arc::new(Mutex::new(Reconciler::new(
            MockSysFs::new(),
            Policy::default(),
            actor,
            false,
        )));
        let acl = VarlinkAcl {
            read_uids: vec![my_uid],
            ..VarlinkAcl::default()
        };

        let server_sock = sock_path.clone();
        let server_rec = Arc::clone(&reconciler);
        let handle = tokio::task::spawn(async move {
            let _ = run_async_varlink(
                &server_sock,
                server_rec,
                acl,
                PathBuf::from("/nonexistent"),
                PolicyLoadOptions::default(),
            )
            .await;
        });

        // Give listener a moment to bind.
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Client 1 connects and stalls mid-frame (never sends NUL).
        let mut slow_client = UnixStream::connect(&sock_path).await.unwrap();
        slow_client.write_all(b"{\"method\":").await.unwrap();

        // Client 2 sends a complete ListRules request and must finish quickly (< 500ms),
        // proving Client 1 did NOT freeze the single-threaded runtime!
        let mut fast_client = UnixStream::connect(&sock_path).await.unwrap();
        fast_client
            .write_all(&encode_request(&VarlinkMethod::ListRules))
            .await
            .unwrap();

        let mut resp = Vec::new();
        let mut b = [0u8; 1];
        tokio::time::timeout(Duration::from_millis(500), async {
            loop {
                let n = fast_client.read(&mut b).await.unwrap();
                if n == 0 || b[0] == 0 {
                    break;
                }
                resp.push(b[0]);
            }
        })
        .await
        .expect("fast client timed out — slow client blocked the runtime!");

        let text = String::from_utf8(resp).unwrap();
        assert!(text.contains(r#""rules":[]"#), "unexpected response: {text}");

        handle.abort();
        let _ = std::fs::remove_file(&sock_path);
    });
}
