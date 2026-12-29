//! The skeleton end to end: log bridge, VP thread lifecycle and the gRPC endpoint.

mod common;

use darust::grpc::api::{
    vp_control_client::VpControlClient, GetInfoRequest, GetPolicyStatusRequest, SetPolicyRequest,
};
use darust::{vp, G_LOG_LEVEL_WARNING};
use std::time::{Duration, Instant};

fn wait_for_log(message: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while common::logged(message).is_empty() {
        assert!(
            Instant::now() < deadline,
            "missing {message}: {:?}",
            common::logged("")
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn log_lines_reach_the_agent_logger_with_prefix_level_and_target() {
    common::init_logging();
    log::warn!("bridge-check warn line");

    let lines = common::logged("bridge-check warn line");
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0].level, G_LOG_LEVEL_WARNING);
    // The target is the module path of the caller: here, the test crate `skeleton`.
    assert_eq!(lines[0].line, "[vp] [skeleton] bridge-check warn line");
}

/// The agent's `main` is C, so SIGPIPE is at its default when the Rust side starts. Tetragon
/// stopping, or a `vp-cli` interrupted, must not end the agent.
#[test]
fn a_write_to_a_peer_that_is_gone_fails_and_does_not_end_the_agent() {
    use std::os::fd::AsRawFd;
    let _guard = common::lifecycle_lock();
    common::init_logging();
    // As in the agent: the Rust test harness ignores SIGPIPE, a C `main` does not.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };

    assert!(vp::start());
    let (ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
    drop(theirs);
    // A plain `write`, as a vectored write of the gRPC transport is: it raises SIGPIPE.
    let written = unsafe { libc::write(ours.as_raw_fd(), b"x".as_ptr().cast(), 1) };
    let error = std::io::Error::last_os_error();
    assert_eq!(written, -1);
    assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
    vp::stop();
}

#[test]
fn started_thread_serves_grpc_and_stop_removes_the_socket() {
    let _guard = common::lifecycle_lock();
    common::init_logging();
    let socket = common::test_storage().join(vp::GRPC_SOCKET);

    assert!(vp::start());
    assert!(vp::is_running());
    assert!(vp::start(), "a second start is a no-op");
    wait_for_log("VP gRPC listening");

    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let mut client = VpControlClient::connect(format!("unix://{}", socket.display()))
                .await
                .unwrap();

            let info = client.get_info(GetInfoRequest {}).await.unwrap();
            assert!(info.into_inner().ok);

            // Before any policy there is nothing to report.
            let status = client
                .get_policy_status(GetPolicyStatusRequest {})
                .await
                .unwrap()
                .into_inner();
            assert_eq!(status.revision, None);
            assert!(status.patches.is_empty() && status.retiring.is_empty());

            // A valid policy is accepted at once and then reaches the patch manager.
            let policy_json = r#"{
                "revision": 7001,
                "packages": {"CVE-2024-2961": {"block-gconv-module": {"mode": "monitor"}}}
            }"#;
            client
                .set_policy(SetPolicyRequest {
                    policy_json: policy_json.into(),
                })
                .await
                .unwrap();
            assert_eq!(
                common::logged("policy revision 7001: CVE-2024-2961/block-gconv-module").len(),
                1
            );
            // This storage holds no package, so the assignment cannot be resolved.
            wait_for_log("CVE-2024-2961/block-gconv-module: Unresolved");
            let lines = common::logged("CVE-2024-2961/block-gconv-module: Unresolved");
            assert!(
                lines[0].line.contains("the package cannot be read"),
                "{lines:?}"
            );

            // The status reports the patch with its assignment.
            let status = client
                .get_policy_status(GetPolicyStatusRequest {})
                .await
                .unwrap()
                .into_inner();
            assert_eq!(status.revision, Some(7001));
            let [patch] = status.patches.as_slice() else {
                panic!("expected one patch: {status:?}")
            };
            assert_eq!(patch.package, "CVE-2024-2961");
            assert_eq!(patch.patch, "block-gconv-module");
            assert_eq!(patch.package_version, None);
            let assignment = patch.assignment.as_ref().unwrap();
            assert_eq!(assignment.mode, "monitor");
            assert_eq!(assignment.variant, None);
            assert_eq!(assignment.phase, "Unresolved");
            assert_eq!(assignment.reason, "Install");
            assert!(assignment
                .error
                .as_ref()
                .unwrap()
                .starts_with("the package cannot be read"));
            assert!(assignment.active.is_none() && assignment.candidate.is_none());

            // An invalid policy is refused with the reason and never reaches apply.
            let status = client
                .set_policy(SetPolicyRequest {
                    policy_json: r#"{"revision": 7002, "packages": {"CVE-1": {}}}"#.into(),
                })
                .await
                .unwrap_err();
            assert_eq!(status.code(), tonic::Code::InvalidArgument);
            assert_eq!(
                status.message(),
                "invalid policy: package CVE-1 lists no patch"
            );
            assert!(common::logged("policy revision 7002").is_empty());
        });

    vp::stop();
    assert!(!vp::is_running());
    assert!(!socket.exists(), "stop must remove the gRPC socket");
    vp::stop();
}
