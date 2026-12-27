//! Exercise the C command boundary, POC thread and native RPCs in one process.
mod common;

use darust::command::da_rust_vp_set_policy;
use darust::tetragon::api::fine_guidance_sensors_server::{
    FineGuidanceSensors, FineGuidanceSensorsServer,
};
use darust::tetragon::api::*;
use std::ffi::CString;
use std::fs;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::UnixListener;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::{Request, Response, Status};

#[derive(Default)]
struct Inventory {
    adds: Vec<AddTracingPolicyRequest>,
    policies: Vec<TracingPolicyStatus>,
    unavailable: bool,
    capability: Option<BoolValue>,
    capability_unavailable: bool,
    get_info_calls: usize,
    reject_add: bool,
    monitor_add: bool,
    subscriptions: Vec<Vec<String>>,
    events: Option<tokio::sync::mpsc::Sender<Result<GetEventsResponse, Status>>>,
}

#[derive(Clone, Default)]
struct Daemon(Arc<Mutex<Inventory>>);

#[tonic::async_trait]
impl FineGuidanceSensors for Daemon {
    type GetEventsStream =
        tokio_stream::wrappers::ReceiverStream<Result<GetEventsResponse, Status>>;

    async fn get_events(
        &self,
        request: Request<GetEventsRequest>,
    ) -> Result<Response<Self::GetEventsStream>, Status> {
        let request = request.into_inner();
        assert_eq!(request.allow_list.len(), 1);
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        let mut state = self.0.lock().unwrap();
        state
            .subscriptions
            .push(request.allow_list[0].policy_names.clone());
        state.events = Some(tx);
        Ok(Response::new(tokio_stream::wrappers::ReceiverStream::new(
            rx,
        )))
    }

    async fn delete_tracing_policy(
        &self,
        request: Request<DeleteTracingPolicyRequest>,
    ) -> Result<Response<DeleteTracingPolicyResponse>, Status> {
        let request = request.into_inner();
        assert_eq!(request.domain, "grpc");
        assert!(request.namespace.is_empty());
        let mut state = self.0.lock().unwrap();
        assert_eq!(state.policies[0].name, request.name);
        state.policies.remove(0);
        Ok(Response::new(DeleteTracingPolicyResponse {}))
    }

    async fn get_version(
        &self,
        _: Request<GetVersionRequest>,
    ) -> Result<Response<GetVersionResponse>, Status> {
        Ok(Response::new(GetVersionResponse {
            version: "v1.8.0".into(),
        }))
    }

    async fn get_info(
        &self,
        _: Request<GetInfoRequest>,
    ) -> Result<Response<GetInfoResponse>, Status> {
        let mut state = self.0.lock().unwrap();
        state.get_info_calls += 1;
        if state.capability_unavailable {
            return Err(Status::unavailable("capability service offline"));
        }
        Ok(Response::new(GetInfoResponse {
            probes: state
                .capability
                .clone()
                .into_iter()
                .map(|enabled| get_info_response::Probe {
                    name: "uprobe_regs_change".into(),
                    enabled: Some(enabled),
                })
                .collect(),
        }))
    }

    async fn list_tracing_policies(
        &self,
        _: Request<ListTracingPoliciesRequest>,
    ) -> Result<Response<ListTracingPoliciesResponse>, Status> {
        let state = self.0.lock().unwrap();
        if state.unavailable {
            return Err(Status::unavailable("inventory offline"));
        }
        Ok(Response::new(ListTracingPoliciesResponse {
            policies: state.policies.clone(),
        }))
    }

    async fn add_tracing_policy(
        &self,
        request: Request<AddTracingPolicyRequest>,
    ) -> Result<Response<AddTracingPolicyResponse>, Status> {
        let request = request.into_inner();
        let policy: serde_yaml_ng::Value = serde_yaml_ng::from_str(&request.yaml).unwrap();
        let mut state = self.0.lock().unwrap();
        if state.reject_add {
            return Err(Status::failed_precondition("test replacement failed"));
        }
        let mode = if policy["spec"]["uprobes"][0]["selectors"][0]["matchActions"][0]["action"]
            == "Post"
        {
            TracingPolicyMode::TpModeMonitorOnly as i32
        } else if state.monitor_add {
            2
        } else {
            1
        };
        state.policies.push(TracingPolicyStatus {
            id: 42,
            name: policy["metadata"]["name"].as_str().unwrap().into(),
            domain: request.domain.clone(),
            state: 1,
            mode,
            sensors: vec!["kprobe".into()],
            ..Default::default()
        });
        state.adds.push(request);
        Ok(Response::new(AddTracingPolicyResponse {}))
    }
}

fn send(ids: &[&str]) {
    let names: Vec<_> = ids.iter().map(|id| CString::new(*id).unwrap()).collect();
    let pointers: Vec<_> = names.iter().map(|id| id.as_ptr()).collect();
    assert!(unsafe { da_rust_vp_set_policy(pointers.as_ptr(), pointers.len()) });
}

async fn wait_for(message: &str, count: usize) {
    tokio::time::timeout(darust::vp::TICK_INTERVAL + Duration::from_secs(5), async {
        while common::logged(message).len() < count {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("missing {message}: {:?}", common::logged("")));
}

fn latest_report() -> serde_json::Value {
    let entry = common::logged(" report=").pop().unwrap();
    serde_json::from_str(entry.line.split_once(" report=").unwrap().1).unwrap()
}

use darust::grpc::api::{self as vp, vp_control_client::VpControlClient};
type Client = VpControlClient<tonic::transport::Channel>;

async fn read_packages(client: &mut Client) -> serde_json::Value {
    serde_json::json!(client
        .list_packages(vp::ListPackagesRequest {})
        .await
        .unwrap()
        .into_inner())
}
async fn read_patches(client: &mut Client) -> serde_json::Value {
    serde_json::json!(client
        .list_instances(vp::ListInstancesRequest::default())
        .await
        .unwrap()
        .into_inner())
}
async fn read_incidents(client: &mut Client) -> serde_json::Value {
    serde_json::json!(client
        .list_incidents(vp::ListIncidentsRequest {})
        .await
        .unwrap()
        .into_inner())
}

#[tokio::test]
async fn apply_only_requested_packages_and_rediscover_worker_ids() {
    let dir = tempfile::tempdir().unwrap();
    let storage = CString::new(dir.path().as_os_str().as_encoded_bytes()).unwrap();
    assert!(unsafe { darust::da_rust_init(storage.as_ptr()) });
    fs::create_dir(dir.path().join("tetragon")).unwrap();
    let socket = dir.path().join("tetragon/tetragon.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let daemon = Daemon::default();
    let server = FineGuidanceSensorsServer::new(daemon.clone());
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(server)
            .serve_with_incoming(UnixListenerStream::new(listener))
            .await
            .unwrap();
    });
    // This integration test has its own process and a single-threaded runtime.
    std::env::remove_var("TETRAGON_SOCKET");
    std::env::remove_var("TETRAGON_HOST_ROOT");
    let root = dir.path().join("vp");
    let id = "CVE-2024-0582";
    let artifact = "apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata: {name: source}\nspec: {kprobes: [], uprobes: [{path: /usr/lib/example.so, symbols: [demo]}]}\n";
    for package in [id, "CVE-2024-1111", "CVE-2024-2222"] {
        let path = root.join(package);
        fs::create_dir_all(&path).unwrap();
        fs::write(
            path.join("manifest.yaml"),
            format!(
                "apiVersion: vp/v1alpha1
kind: PatchPackage
metadata: {{id: {package}, version: '1.0.0'}}
variants:
  - {{name: unavailable, worker: unregistered, artifact: unused}}
  - {{name: demo, worker: tetragon, artifact: policy.yaml}}
"
            ),
        )
        .unwrap();
        fs::write(path.join("policy.yaml"), artifact).unwrap();
    }
    std::os::unix::fs::symlink(root.join(id), root.join("CVE-2024-3333")).unwrap();
    fs::write(root.join("CVE-2024-2222/manifest.yaml"), "kind: invalid").unwrap();
    assert!(darust::da_rust_start());
    wait_for("Connected to Tetragon version=v1.8.0", 1).await;
    let endpoint = dir.path().join("vp.grpc.sock");
    wait_for("VP gRPC listening", 1).await;
    let mut client = VpControlClient::connect(format!("unix://{}", endpoint.display()))
        .await
        .unwrap();
    let handlers = client
        .list_handlers(vp::ListHandlersRequest {})
        .await
        .unwrap()
        .into_inner()
        .handlers;
    assert!(handlers.iter().any(|h| h.worker == "tetragon"));
    assert_eq!(
        handlers.iter().any(|h| h.worker == "ebpf"),
        cfg!(feature = "native-ebpf")
    );
    for handler in handlers {
        assert_eq!(handler.status, "healthy", "{handler:?}");
        assert!(handler.checked_at_unix > 0);
        assert!(handler.error.is_none());
    }
    assert!(client
        .get_policy(vp::GetPolicyRequest {})
        .await
        .unwrap()
        .into_inner()
        .policy
        .unwrap()
        .packages
        .is_empty());
    send(&[
        "../escape",
        "CVE-2024-3333",
        "CVE-2024-2222",
        "CVE-2024-4444",
        id,
        id,
    ]);
    wait_for(r#""status":"enabled""#, 1).await;
    wait_for("VP event stream subscribed", 1).await;
    let (tx, name) = {
        let state = daemon.0.lock().unwrap();
        let name = state.policies[0].name.clone();
        assert_eq!(state.subscriptions, [vec![name.clone()]]);
        (state.events.clone().unwrap(), name)
    };
    assert_eq!(
        read_incidents(&mut client).await["incidents"],
        serde_json::json!([])
    );
    let time = Some(EventTime {
        seconds: 123,
        nanos: 456_000_000,
    });
    for (policy, action) in [
        ("other", KprobeAction::Sigkill),
        (&*name, KprobeAction::Post),
        (&*name, KprobeAction::Sigkill),
    ] {
        tx.send(Ok(GetEventsResponse {
            time,
            event: Some(get_events_response::Event::ProcessUprobe(ProcessUprobe {
                policy_name: policy.into(),
                action: action as i32,
                symbol: "gconv".into(),
                process: Some(Process {
                    pid: Some(UInt32Value { value: 1234 }),
                    binary: "/usr/bin/iconv".into(),
                    ..Default::default()
                }),
                ..Default::default()
            })),
        }))
        .await
        .unwrap();
    }
    tx.send(Ok(GetEventsResponse {
        time,
        event: Some(get_events_response::Event::ProcessKprobe(ProcessKprobe {
            policy_name: name.clone(),
            action: KprobeAction::Override as i32,
            function_name: "sys_io_uring_register".into(),
            ..Default::default()
        })),
    }))
    .await
    .unwrap();
    let history = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let reply = read_incidents(&mut client).await;
            if reply["incidents"].as_array().unwrap().len() >= 2 {
                break reply;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(history["incidents"].as_array().unwrap().len(), 2);
    let event = &history["incidents"][1];
    assert_eq!(event["event"], "vp-incident");
    assert_eq!(event["data"]["action"], "kill");
    assert_eq!(event["data"]["timestamp_unix_ms"], 123456);
    assert_eq!(event["data"]["process"]["pid"], 1234);
    assert_eq!(event["data"]["extended_info"]["symbol"], "gconv");
    assert_eq!(history["incidents"][0]["data"]["action"], "override");
    assert_ne!(
        history["incidents"][0]["data"]["incident_id"],
        event["data"]["incident_id"]
    );
    // A broken stream must reconnect even without a new assignment.
    tx.send(Err(Status::unavailable("disconnect")))
        .await
        .unwrap();
    wait_for("VP event stream subscribed", 2).await;
    let first = latest_report();
    assert_eq!(first["worker_internal_id"], "42");
    assert_eq!(first["extended_info"]["state"], "TP_STATE_ENABLED");
    assert_eq!(first["extended_info"]["mode"], "TP_MODE_ENFORCE");
    assert_eq!(first["extended_info"]["sensors"][0], "kprobe");
    assert!(first["checked_at_unix"].is_u64());
    assert!(!common::logged("ListTracingPolicies response:").is_empty());
    assert_eq!(common::logged("VP processing failed").len(), 4);
    assert_eq!(
        fs::read_to_string(root.join(id).join("policy.yaml")).unwrap(),
        artifact
    );
    {
        let mut state = daemon.0.lock().unwrap();
        assert_eq!(state.adds.len(), 1);
        assert_eq!(state.adds[0].domain, "grpc");
        let sent: serde_yaml_ng::Value = serde_yaml_ng::from_str(&state.adds[0].yaml).unwrap();
        assert_eq!(
            sent["spec"]["uprobes"][0]["path"],
            "/host/usr/lib/example.so"
        );
        assert_eq!(sent["spec"]["kprobes"].as_sequence().unwrap().len(), 0);
        assert!(state.policies[0].name.starts_with("gc-vp-cve-2024-0582-"));
        state.unavailable = true;
    }
    let policy = serde_json::json!(client
        .get_policy(vp::GetPolicyRequest {})
        .await
        .unwrap()
        .into_inner());
    assert_eq!(policy["policy"]["packages"].as_array().unwrap().len(), 6);
    let packages = read_packages(&mut client).await;
    let entries = packages["packages"].as_array().unwrap();
    assert_eq!(entries.len(), 5);
    assert_eq!(entries.iter().filter(|e| e["error"].is_string()).count(), 4);
    let loaded = entries.iter().find(|e| e["package_id"] == id).unwrap();
    assert_eq!(loaded["variant"], "demo");
    assert!(loaded.get("artifact").is_none());
    let selected = client
        .list_patches(vp::ListPatchesRequest {})
        .await
        .unwrap()
        .into_inner()
        .patches;
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].package_id, id);
    for (worker, count) in [("ebpf", 0), ("tetragon", 1)] {
        let filtered = client
            .list_instances(vp::ListInstancesRequest {
                worker: Some(worker.into()),
            })
            .await
            .unwrap()
            .into_inner()
            .instances;
        assert_eq!(filtered.len(), count);
        if let Some(row) = filtered.first() {
            assert_eq!(row.selection, "selected");
        }
    }
    let patches = read_patches(&mut client).await;
    assert_eq!(patches["instances"].as_array().unwrap().len(), 1);
    let patch = &patches["instances"][0];
    for key in ["instance_id", "package_id", "patch_id", "version", "worker"] {
        assert_eq!(event["data"][key], patch[key]);
    }
    assert_eq!(patch["patch_id"], "CVE-2024-0582-demo");
    assert_eq!(patch["patch_id"], loaded["patch_id"]);
    assert_eq!(patch["instance_id"], loaded["instance_id"]);
    assert_eq!(patch["instance_id"].as_str().unwrap().len(), 36);
    assert!(patch.get("fingerprint").is_none());
    assert_eq!(patch["report"]["worker_internal_id"], "42");
    assert!(patch["handle"].is_string());
    assert!(patch.get("artifact").is_none());
    // No further assignment is needed to observe failures or recovery.
    wait_for(r#""status":"unknown""#, 1).await;
    let unavailable = latest_report();
    let failed = client
        .list_handlers(vp::ListHandlersRequest {})
        .await
        .unwrap()
        .into_inner()
        .handlers
        .into_iter()
        .find(|h| h.worker == "tetragon")
        .unwrap();
    assert_eq!(failed.status, "unhealthy");
    assert!(failed.error.unwrap().contains("inventory offline"));
    assert_eq!(failed.checked_at_unix, unavailable["checked_at_unix"]);
    assert_eq!(unavailable["worker_internal_id"], "42");
    assert!(unavailable["error"]
        .as_str()
        .unwrap()
        .contains("inventory offline"));
    {
        let mut state = daemon.0.lock().unwrap();
        state.unavailable = false;
        state.policies[0].id = 57;
        state.policies[0].state = 2;
    }
    wait_for(r#""status":"disabled""#, 1).await;
    let recovered = client
        .list_handlers(vp::ListHandlersRequest {})
        .await
        .unwrap()
        .into_inner()
        .handlers
        .into_iter()
        .find(|h| h.worker == "tetragon")
        .unwrap();
    assert_eq!(recovered.status, "healthy");
    assert!(recovered.error.is_none());
    assert_eq!(latest_report()["worker_internal_id"], "57");
    assert_eq!(common::logged("worker ID changed from 42 to 57").len(), 1);
    send(&[id]);
    wait_for("Received VP policy: 1 packages", 1).await;
    let before = common::logged("ListTracingPolicies response:").len();
    wait_for("ListTracingPolicies response:", before + 1).await;
    {
        let mut state = daemon.0.lock().unwrap();
        state.policies[0].state = 3;
        state.policies[0].error = "hook failed".into();
    }
    wait_for(r#""status":"error""#, 1).await;
    assert_eq!(latest_report()["error"], "hook failed");
    daemon.0.lock().unwrap().policies.clear();
    // Initial pre-add inspection and the later external deletion both report missing.
    wait_for(r#""status":"missing""#, 2).await;
    assert!(latest_report()["worker_internal_id"].is_null());
    assert_eq!(daemon.0.lock().unwrap().adds.len(), 1);
    // Reapply after external deletion, then withdraw a live policy.
    send(&[id]);
    wait_for(r#""status":"enabled""#, 2).await;
    assert_eq!(daemon.0.lock().unwrap().policies.len(), 1);
    send(&[]);
    wait_for("confirmed removal", 1).await;
    assert!(daemon.0.lock().unwrap().policies.is_empty());
    assert_eq!(
        read_patches(&mut client).await,
        serde_json::json!({"instances":[]})
    );
    assert_eq!(
        read_packages(&mut client).await,
        serde_json::json!({"packages":[]})
    );
    assert_eq!(read_incidents(&mut client).await, history);
    assert_eq!(daemon.0.lock().unwrap().get_info_calls, 0);
    check_capability_selection(&root, &mut client, &daemon).await;
    darust::da_rust_stop();
    assert!(!endpoint.exists());
}

async fn check_capability_selection(root: &std::path::Path, client: &mut Client, daemon: &Daemon) {
    let id = "CVE-2024-2961";
    let enforce = || {
        let name = CString::new(id).unwrap();
        assert!(unsafe {
            darust::command::da_rust_vp_set_policy_with_modes(
                [name.as_ptr()].as_ptr(),
                [2].as_ptr(),
                1,
            )
        });
    };
    let package = root.join(id);
    fs::create_dir_all(package.join("artifacts")).unwrap();
    for (path, contents) in [
        (
            "manifest.yaml",
            include_str!("../../cve-examples/CVE-2024-2961/manifest.yaml"),
        ),
        (
            "artifacts/observe-gconv.yaml",
            include_str!("../../cve-examples/CVE-2024-2961/artifacts/observe-gconv.yaml"),
        ),
        (
            "artifacts/deny-gconv.yaml",
            include_str!("../../cve-examples/CVE-2024-2961/artifacts/deny-gconv.yaml"),
        ),
        (
            "artifacts/override-gconv.yaml",
            include_str!("../../cve-examples/CVE-2024-2961/artifacts/override-gconv.yaml"),
        ),
    ] {
        fs::write(package.join(path), contents).unwrap();
    }

    daemon.0.lock().unwrap().capability = Some(BoolValue { value: false });
    enforce();
    wait_for("patch_id=CVE-2024-2961-deny-gconv", 2).await;
    let selected = read_packages(client).await;
    assert_eq!(selected["packages"][0]["variant"], "deny-gconv");
    let original = {
        let state = daemon.0.lock().unwrap();
        assert_eq!(state.get_info_calls, 1);
        assert_eq!(state.policies.len(), 1);
        state.policies[0].name.clone()
    };

    for (index, offline) in [false, true].into_iter().enumerate() {
        {
            let mut state = daemon.0.lock().unwrap();
            state.capability = None;
            state.capability_unavailable = offline;
        }
        enforce();
        wait_for("condition unresolved", index + 1).await;
        let packages = read_packages(client).await;
        let error = packages["packages"][0]["error"].as_str().unwrap();
        assert!(error.contains(if offline {
            "capability service offline"
        } else {
            "did not report probe"
        }));
        let state = daemon.0.lock().unwrap();
        assert_eq!(state.get_info_calls, index + 2);
        assert_eq!(state.policies.len(), 1);
        assert_eq!(state.policies[0].name, original);
    }

    {
        let mut state = daemon.0.lock().unwrap();
        state.capability = Some(BoolValue { value: true });
        state.capability_unavailable = false;
        state.reject_add = true;
    }
    enforce();
    wait_for("test replacement failed", 1).await;
    assert_eq!(
        read_packages(client).await["packages"][0]["variant"],
        "override-gconv"
    );
    {
        let mut state = daemon.0.lock().unwrap();
        assert_eq!(state.get_info_calls, 4);
        assert_eq!(state.policies.len(), 1);
        assert_eq!(state.policies[0].name, original);
        state.reject_add = false;
        state.monitor_add = true;
    }
    enforce();
    wait_for(r#""status":"monitoring""#, 1).await;
    {
        let mut state = daemon.0.lock().unwrap();
        assert_eq!(state.get_info_calls, 5);
        assert_eq!(state.policies.len(), 2);
        assert_eq!(state.policies[0].name, original);
        state.policies[1].mode = 1;
    }
    enforce();
    wait_for(&format!("confirmed removal handle={original}"), 1).await;
    let patches = read_patches(client).await;
    assert_eq!(patches["instances"].as_array().unwrap().len(), 1);
    assert_eq!(patches["instances"][0]["variant"], "override-gconv");
    assert_eq!(patches["instances"][0]["report"]["status"], "enabled");
    let enforced = {
        let state = daemon.0.lock().unwrap();
        assert_eq!(state.get_info_calls, 6);
        assert_eq!(state.policies.len(), 1);
        assert_ne!(state.policies[0].name, original);
        let sent: serde_yaml_ng::Value =
            serde_yaml_ng::from_str(&state.adds.last().unwrap().yaml).unwrap();
        let action = &sent["spec"]["uprobes"][0]["selectors"][0]["matchActions"][0];
        assert_eq!(action["action"], "Override");
        assert_eq!(action["argError"].as_i64(), Some(6));
        state.policies[0].name.clone()
    };

    // A gRPC monitor request replaces the enforcing CJR assignment without
    // probing for register override support.
    use darust::grpc::api::{Mode, VpPolicy};
    client
        .apply_policy(VpPolicy {
            packages: vec![id.into()],
            modes: [(id.into(), Mode::Monitor as i32)].into(),
        })
        .await
        .unwrap();
    wait_for(&format!("confirmed removal handle={enforced}"), 1).await;
    let patches = read_patches(client).await;
    assert_eq!(patches["instances"].as_array().unwrap().len(), 1);
    assert_eq!(patches["instances"][0]["variant"], "observe-gconv");
    assert_eq!(patches["instances"][0]["report"]["status"], "monitoring");
    let handle = {
        let state = daemon.0.lock().unwrap();
        assert_eq!(state.get_info_calls, 6);
        assert_eq!(state.policies.len(), 1);
        state.policies[0].name.clone()
    };
    let tx = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            {
                let state = daemon.0.lock().unwrap();
                if state
                    .subscriptions
                    .last()
                    .is_some_and(|names| names == std::slice::from_ref(&handle))
                {
                    break state.events.clone().unwrap();
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    tx.send(Ok(GetEventsResponse {
        time: Some(EventTime {
            seconds: 124,
            nanos: 0,
        }),
        event: Some(get_events_response::Event::ProcessUprobe(ProcessUprobe {
            policy_name: handle,
            action: KprobeAction::Post as i32,
            symbol: "gconv".into(),
            ..Default::default()
        })),
    }))
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while read_incidents(client).await["incidents"][0]["data"]["action"] != "monitor" {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}
