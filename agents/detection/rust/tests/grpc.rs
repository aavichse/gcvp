//! Both control paths feed the same live worker and diagnostics.
mod common;

use darust::command::{current_policy, da_rust_vp_set_policy, Mode};
use darust::grpc::api::*;
use darust::grpc::api::{vp_control_client::VpControlClient, Mode as WireMode, VpPolicy};
use std::ffi::CString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use tokio::time::{sleep, timeout};

async fn wait_for(message: &str) {
    timeout(Duration::from_secs(5), async {
        while common::logged(message).is_empty() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("missing {message}: {:?}", common::logged("")));
}

// Policy acceptance can precede reconciliation. Observe the worker independently.
async fn wait_for_packages(path: &Path, expected: &[&str]) {
    timeout(Duration::from_secs(5), async {
        loop {
            let mut client = VpControlClient::connect(format!("unix://{}", path.display()))
                .await
                .unwrap();
            let reply = client
                .list_packages(ListPackagesRequest {})
                .await
                .unwrap()
                .into_inner();
            let ids = reply.packages.iter().map(|entry| entry.package_id.as_str());
            if ids.eq(expected.iter().copied()) {
                return;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("worker did not process {expected:?}"));
}

#[tokio::test]
async fn cjr_and_grpc_replace_the_same_policy() {
    let dir = tempfile::tempdir().unwrap();
    let storage = CString::new(dir.path().as_os_str().as_encoded_bytes()).unwrap();
    assert!(unsafe { darust::da_rust_init(storage.as_ptr()) });
    let socket = dir.path().join("vp.grpc.sock");
    let diagnostics = dir.path().join("vp.sock");
    let cjr = [c"CVE-2024-0582".as_ptr()];

    // A stalled registration must block diagnostics, but not shutdown.
    let daemon = dir.path().join("stalled.sock");
    std::env::set_var("TETRAGON_SOCKET", &daemon);
    let listener = tokio::net::UnixListener::bind(&daemon).unwrap();
    assert!(darust::da_rust_start());
    let (_peer, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    assert!(!socket.exists());
    let before = std::time::Instant::now();
    darust::da_rust_stop();
    assert!(before.elapsed() < Duration::from_secs(2));
    drop(listener);
    std::env::set_var("TETRAGON_SOCKET", dir.path().join("missing.sock"));

    // A bind failure leaves the existing file and CJR intact.
    fs::write(&socket, "occupied").unwrap();
    assert!(darust::da_rust_start());
    wait_for("VP gRPC unavailable").await;
    assert!(unsafe { da_rust_vp_set_policy(cjr.as_ptr(), 1) });
    assert_eq!(current_policy().packages, ["CVE-2024-0582"]);
    assert!(!diagnostics.exists());
    darust::da_rust_stop();
    assert_eq!(fs::read_to_string(&socket).unwrap(), "occupied");
    fs::remove_file(&socket).unwrap();

    // Simulate a stale socket from an interrupted run.
    drop(std::os::unix::net::UnixListener::bind(&socket).unwrap());
    assert!(darust::da_rust_start());
    wait_for("VP gRPC listening").await;
    assert_eq!(
        fs::metadata(&socket).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let mut client = VpControlClient::connect(format!("unix://{}", socket.display()))
        .await
        .unwrap();
    assert_eq!(current_policy().packages, ["CVE-2024-0582"]);

    let handlers = client
        .list_handlers(ListHandlersRequest {})
        .await
        .unwrap()
        .into_inner()
        .handlers;
    let failed = handlers.iter().find(|h| h.worker == "tetragon").unwrap();
    assert_eq!(failed.status, "init_failed");
    assert!(failed.error.as_deref().unwrap().contains("missing.sock"));
    #[cfg(feature = "native-ebpf")]
    assert!(handlers
        .iter()
        .any(|h| h.worker == "ebpf" && h.status == "healthy"));

    assert!(!diagnostics.exists());
    let a = "CVE-2024-1111";
    let b = "CVE-2024-2222";
    let c = "CVE-2024-3333";
    client
        .apply_policy(VpPolicy {
            packages: vec![a.into(), b.into(), c.into()],
            modes: [
                (a.into(), WireMode::Monitor as i32),
                (b.into(), WireMode::Enforce as i32),
                (c.into(), WireMode::Default as i32),
            ]
            .into(),
        })
        .await
        .unwrap();
    assert_eq!(current_policy().modes[a], Mode::Monitor);
    wait_for_packages(&socket, &[a, b, c]).await;

    for (id, mode) in [(a, 99), (b, WireMode::Enforce as i32), (c, 0)] {
        let err = client
            .apply_policy(VpPolicy {
                packages: vec![a.into()],
                modes: [(id.into(), mode)].into(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }
    let reply = client
        .get_policy(GetPolicyRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(reply.resolution[a], "failed");
    let policy = reply.policy.unwrap();
    assert_eq!(policy.packages, [a, b, c]);
    assert_eq!(policy.modes[a], WireMode::Monitor as i32);
    assert_eq!(policy.modes[b], WireMode::Enforce as i32);
    assert!(!policy.modes.contains_key(c));
    assert!(client
        .list_patches(ListPatchesRequest {})
        .await
        .unwrap()
        .into_inner()
        .patches
        .is_empty());

    assert!(unsafe { da_rust_vp_set_policy(cjr.as_ptr(), 1) });
    assert_eq!(current_policy().packages, ["CVE-2024-0582"]);
    assert!(current_policy().modes.is_empty());
    wait_for_packages(&socket, &["CVE-2024-0582"]).await;
    client.apply_policy(VpPolicy::default()).await.unwrap();
    assert!(current_policy().packages.is_empty());
    wait_for_packages(&socket, &[]).await;
    darust::da_rust_stop();
    assert!(!socket.exists());
    assert!(!diagnostics.exists());
}
