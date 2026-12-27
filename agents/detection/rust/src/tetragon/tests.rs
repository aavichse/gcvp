use super::*;
use PatchInstanceStatus as Status;
use TracingPolicyMode::*;
use TracingPolicyState::*;

#[test]
fn translates_worker_state_and_mode() {
    for (state, mode, error, expected) in [
        (TpStateEnabled, TpModeEnforce, "", Status::Enabled),
        (TpStateEnabled, TpModeMonitor, "", Status::Monitoring),
        (TpStateEnabled, TpModeMonitorOnly, "", Status::Monitoring),
        (TpStateEnabled, TpModeUnknown, "", Status::Unknown),
        (
            TpStateEnabled,
            TpModeEnforce,
            "hook failed",
            Status::Degraded,
        ),
        (TpStatePartiallyEnabled, TpModeEnforce, "", Status::Degraded),
        (TpStateDisabled, TpModeMonitor, "", Status::Disabled),
        (TpStateLoading, TpModeUnknown, "", Status::Pending),
        (TpStateUnloading, TpModeEnforce, "", Status::Pending),
        (TpStateSkipped, TpModeEnforce, "", Status::Skipped),
        (TpStateLoadError, TpModeUnknown, "", Status::Error),
        (TpStateError, TpModeEnforce, "", Status::Error),
        (TpStateUnknown, TpModeEnforce, "", Status::Unknown),
    ] {
        let result = observation(TracingPolicyStatus {
            state: state as i32,
            mode: mode as i32,
            error: error.into(),
            ..Default::default()
        });
        assert_eq!(result.status, expected, "{state:?} {mode:?}");
        assert_eq!(result.extended_info["state"], state.as_str_name());
        assert_eq!(result.extended_info["mode"], mode.as_str_name());
    }
}

#[test]
fn maps_only_uprobe_paths_for_container_deployments() {
    let mut policy: Value = serde_yaml_ng::from_str(
        "spec:
  uprobes:
    - {path: /usr/lib/example.so, symbols: [demo]}
    - {path: /opt/app}
  kprobes: [{call: sys_read}]",
    )
    .unwrap();
    let original = policy.clone();
    resolve_uprobe_paths(&mut policy, Path::new("")).unwrap();
    assert_eq!(policy, original);
    resolve_uprobe_paths(&mut policy, Path::new("/host/")).unwrap();
    assert_eq!(
        policy["spec"]["uprobes"][0]["path"],
        "/host/usr/lib/example.so"
    );
    assert_eq!(policy["spec"]["uprobes"][1]["path"], "/host/opt/app");
    assert_eq!(policy["spec"]["uprobes"][0]["symbols"][0], "demo");
    assert_eq!(policy["spec"]["kprobes"], original["spec"]["kprobes"]);
}

#[test]
fn leaves_kprobe_policy_unchanged_and_rejects_invalid_paths() {
    let mut policy: Value = serde_yaml_ng::from_str("spec: {kprobes: []}").unwrap();
    let original = policy.clone();
    resolve_uprobe_paths(&mut policy, Path::new("/host")).unwrap();
    assert_eq!(policy, original);
    for path in ["relative", "/usr/../../escape"] {
        let mut policy: Value =
            serde_yaml_ng::from_str(&format!("spec: {{uprobes: [{{path: {path}}}]}}")).unwrap();
        assert!(resolve_uprobe_paths(&mut policy, Path::new("/host")).is_err());
    }
}

#[test]
fn monitor_rejects_blocking_actions_even_in_return_selectors() {
    for field in ["matchActions", "matchReturnActions"] {
        for action in ["Post", "Sigkill", "Override", "Signal"] {
            let yaml: Value = serde_yaml_ng::from_str(&format!(
                "kprobes: [{{selectors: [{{{field}: [{{action: {action}}}]}}]}}]"
            ))
            .unwrap();
            assert_eq!(validate_monitor(&yaml).is_ok(), action == "Post");
        }
    }
}
