//! The Tetragon worker, against an in-process fake Tetragon daemon on a Unix socket.

mod common;

use common::{GCONV, GCONV_PATCH};
use darust::assignment::{Instance, Phase, Reason};
use darust::manager::PatchManager;
use darust::patch::{FactValue, When, WorkerKind};
use darust::policy::{parse, Mode};
use darust::tetragon::api::fine_guidance_sensors_server::{
    FineGuidanceSensors, FineGuidanceSensorsServer,
};
use darust::tetragon::api::*;
use darust::tetragon::{TetragonWorker, FACT_UPROBE_REGS_CHANGE};
use darust::worker::{InstanceStatus, Worker};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::net::UnixListener;
use tokio::sync::oneshot;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::{Request, Response, Status};

/// What the fake daemon holds and how it is told to behave.
#[derive(Default)]
struct Daemon {
    policies: Vec<TracingPolicyStatus>,
    /// Every tracing policy it was sent, as (yaml, domain).
    added: Vec<(String, String)>,
    deleted: Vec<String>,
    /// The `uprobe_regs_change` probe. None: not reported. Some(None): reported with no value.
    regs_change: Option<Option<bool>>,
    /// The state a newly added policy gets, and its error text.
    add_state: Option<(TracingPolicyState, String)>,
    /// Adding fails with this message.
    add_error: Option<String>,
    delete_fails: bool,
    /// One per connection: the worker asks for the version when it connects.
    connections: usize,
}

struct Fake(Arc<Mutex<Daemon>>);

#[tonic::async_trait]
impl FineGuidanceSensors for Fake {
    async fn add_tracing_policy(
        &self,
        request: Request<AddTracingPolicyRequest>,
    ) -> Result<Response<AddTracingPolicyResponse>, Status> {
        let AddTracingPolicyRequest { yaml, domain } = request.into_inner();
        let mut daemon = self.0.lock().unwrap();
        if let Some(error) = &daemon.add_error {
            return Err(Status::unknown(error.clone()));
        }
        let policy: serde_yaml_ng::Value = serde_yaml_ng::from_str(&yaml).unwrap();
        let name = policy["metadata"]["name"].as_str().unwrap().to_owned();
        if daemon.policies.iter().any(|p| p.name == name) {
            return Err(Status::unknown(format!("policy {name} already exists")));
        }
        let (state, error) = daemon
            .add_state
            .clone()
            .unwrap_or((TracingPolicyState::TpStateEnabled, String::new()));
        daemon.policies.push(TracingPolicyStatus {
            name,
            domain: domain.clone(),
            state: state as i32,
            error,
            ..Default::default()
        });
        daemon.added.push((yaml, domain));
        Ok(Response::new(AddTracingPolicyResponse {}))
    }

    async fn delete_tracing_policy(
        &self,
        request: Request<DeleteTracingPolicyRequest>,
    ) -> Result<Response<DeleteTracingPolicyResponse>, Status> {
        let request = request.into_inner();
        let mut daemon = self.0.lock().unwrap();
        if daemon.delete_fails {
            return Err(Status::unknown("cannot unload"));
        }
        let before = daemon.policies.len();
        daemon
            .policies
            .retain(|p| !(p.name == request.name && p.domain == request.domain));
        if daemon.policies.len() == before {
            return Err(Status::unknown(format!("policy {} not found", request.name)));
        }
        daemon.deleted.push(request.name);
        Ok(Response::new(DeleteTracingPolicyResponse {}))
    }

    async fn get_version(
        &self,
        _: Request<GetVersionRequest>,
    ) -> Result<Response<GetVersionResponse>, Status> {
        self.0.lock().unwrap().connections += 1;
        Ok(Response::new(GetVersionResponse {
            version: "v1.8.0-fake".into(),
        }))
    }

    async fn get_info(
        &self,
        _: Request<GetInfoRequest>,
    ) -> Result<Response<GetInfoResponse>, Status> {
        let probes = match self.0.lock().unwrap().regs_change {
            None => vec![],
            Some(value) => vec![get_info_response::Probe {
                name: "uprobe_regs_change".into(),
                enabled: value.map(|value| BoolValue { value }),
            }],
        };
        Ok(Response::new(GetInfoResponse { probes }))
    }

    async fn list_tracing_policies(
        &self,
        _: Request<ListTracingPoliciesRequest>,
    ) -> Result<Response<ListTracingPoliciesResponse>, Status> {
        Ok(Response::new(ListTracingPoliciesResponse {
            policies: self.0.lock().unwrap().policies.clone(),
        }))
    }
}

/// A running fake daemon. Its state outlives it, so a restart keeps the policies.
struct Server {
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
    socket: PathBuf,
}

fn start(socket: &Path, daemon: &Arc<Mutex<Daemon>>) -> Server {
    let listener = UnixListener::bind(socket).unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let service = FineGuidanceSensorsServer::new(Fake(daemon.clone()));
    let task = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(service)
            .serve_with_incoming_shutdown(UnixListenerStream::new(listener), async {
                let _ = stopped.await;
            })
            .await
            .unwrap();
    });
    Server {
        stop,
        task,
        socket: socket.to_owned(),
    }
}

impl Server {
    /// Close every connection and remove the socket, as when Tetragon stops.
    async fn stop(self) {
        let _ = self.stop.send(());
        tokio::time::timeout(Duration::from_secs(5), self.task)
            .await
            .expect("the fake daemon did not stop")
            .unwrap();
        std::fs::remove_file(&self.socket).unwrap();
    }
}

/// A fake daemon that is running, and a worker pointed at it.
struct Setup {
    daemon: Arc<Mutex<Daemon>>,
    /// Kept so the daemon keeps running for the whole test.
    _server: Server,
    worker: TetragonWorker,
    dir: PathBuf,
}

fn setup(host_root: &str) -> Setup {
    let dir = common::temp_dir("tetragon");
    let socket = dir.join("tetragon.sock");
    let daemon = Arc::new(Mutex::new(Daemon::default()));
    let server = start(&socket, &daemon);
    Setup {
        worker: TetragonWorker::with(socket, PathBuf::from(host_root)),
        daemon,
        _server: server,
        dir,
    }
}

impl Setup {
    fn daemon(&self) -> MutexGuard<'_, Daemon> {
        self.daemon.lock().unwrap()
    }

    /// An instance whose file has this content.
    fn instance(&self, name: &str, content: &str) -> Instance {
        let file = self.dir.join(format!("{name}.yaml"));
        std::fs::write(&file, content).unwrap();
        Instance {
            name: name.to_owned(),
            patch: "CVE-2024-2961/block-gconv-module".into(),
            package_version: "2.0.0".into(),
            variant: "override".into(),
            mode: Mode::Enforce,
            worker: WorkerKind::Tetragon,
            file,
            options: Value::Null,
        }
    }
}

const TRACING_POLICY: &str = r#"
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: written-by-the-author
spec:
  uprobes:
    - path: "/usr/lib/x86_64-linux-gnu/gconv/ISO-2022-CN-EXT.so"
      symbols: ["gconv"]
      selectors:
        - matchActions:
            - action: Override
              argError: 6
  kprobes:
    - call: "sys_io_uring_register"
      syscall: true
"#;

fn policy(name: &str, state: TracingPolicyState) -> TracingPolicyStatus {
    TracingPolicyStatus {
        name: name.into(),
        domain: "grpc".into(),
        state: state as i32,
        ..Default::default()
    }
}

fn regs_change(required: bool) -> When {
    When::from([(FACT_UPROBE_REGS_CHANGE.to_owned(), FactValue::Bool(required))])
}

#[tokio::test]
async fn load_sends_the_file_under_the_instance_name_and_changes_nothing_else() {
    let mut t = setup("");
    let instance = t.instance("vp-cve-2024-2961-block-gconv-module-0123456789ab", TRACING_POLICY);
    t.worker.load(&instance).await.unwrap();

    let (yaml, domain) = t.daemon().added[0].clone();
    assert_eq!(domain, "grpc");
    let sent: serde_yaml_ng::Value = serde_yaml_ng::from_str(&yaml).unwrap();
    let mut expected: serde_yaml_ng::Value = serde_yaml_ng::from_str(TRACING_POLICY).unwrap();
    // The name is the only difference from what the author wrote.
    expected["metadata"]["name"] = instance.name.as_str().into();
    assert_eq!(sent, expected);
}

#[tokio::test]
async fn load_prefixes_uprobe_paths_with_the_host_root() {
    let mut t = setup("/host");
    let instance = t.instance("vp-a", TRACING_POLICY);
    t.worker.load(&instance).await.unwrap();

    let sent: serde_yaml_ng::Value = serde_yaml_ng::from_str(&t.daemon().added[0].0).unwrap();
    assert_eq!(
        sent["spec"]["uprobes"][0]["path"],
        "/host/usr/lib/x86_64-linux-gnu/gconv/ISO-2022-CN-EXT.so"
    );
    // Only uprobe paths change.
    assert_eq!(sent["spec"]["kprobes"][0]["call"], "sys_io_uring_register");
    assert_eq!(sent["spec"]["uprobes"][0]["symbols"][0], "gconv");
}

#[tokio::test]
async fn load_refuses_anything_but_one_host_level_tracing_policy() {
    let mut t = setup("/host");
    for (content, reason) in [
        (
            TRACING_POLICY.replace("kind: TracingPolicy", "kind: TracingPolicyNamespaced"),
            "expected a host-level TracingPolicy",
        ),
        (
            TRACING_POLICY.replace("  name: written-by-the-author", "  name: x\n  namespace: prod"),
            "expected a host-level TracingPolicy",
        ),
        (
            TRACING_POLICY.replace("cilium.io/v1alpha1", "cilium.io/v2"),
            "expected a host-level TracingPolicy",
        ),
        (format!("{TRACING_POLICY}---{TRACING_POLICY}"), "invalid YAML"),
        ("not: [yaml".to_owned(), "invalid YAML"),
        (
            TRACING_POLICY.replace("\"/usr/lib/", "\"usr/lib/"),
            "expected an absolute host uprobe path",
        ),
        (
            TRACING_POLICY.replace("\"/usr/lib/", "\"/usr/../lib/"),
            "expected an absolute host uprobe path",
        ),
    ] {
        let instance = t.instance("vp-bad", &content);
        let error = format!("{:#}", t.worker.load(&instance).await.unwrap_err());
        assert!(error.contains(reason), "{error}");
    }

    let mut instance = t.instance("vp-options", TRACING_POLICY);
    instance.options = serde_json::json!({"attach": []});
    let error = format!("{:#}", t.worker.load(&instance).await.unwrap_err());
    assert_eq!(error, "the tetragon worker takes no options");

    let mut instance = t.instance("vp-missing", TRACING_POLICY);
    instance.file = t.dir.join("absent.yaml");
    assert!(t.worker.load(&instance).await.is_err());

    assert!(t.daemon().added.is_empty(), "nothing reached the daemon");
}

#[tokio::test]
async fn a_rejected_tracing_policy_is_an_error_with_the_daemons_reason() {
    let mut t = setup("");
    t.daemon().add_error = Some("failed to load BPF program: no such symbol".into());
    let instance = t.instance("vp-a", TRACING_POLICY);
    let error = format!("{:#}", t.worker.load(&instance).await.unwrap_err());
    assert_eq!(
        error,
        "AddTracingPolicy: failed to load BPF program: no such symbol"
    );
}

#[tokio::test]
async fn instances_report_only_what_the_agent_loaded_with_its_status() {
    use TracingPolicyState::*;
    let mut t = setup("");
    let with_error = |name: &str, state, error: &str| TracingPolicyStatus {
        error: error.into(),
        ..policy(name, state)
    };
    t.daemon().policies = vec![
        policy("vp-enabled", TpStateEnabled),
        policy("vp-loading", TpStateLoading),
        policy("vp-unloading", TpStateUnloading),
        with_error("vp-load-error", TpStateLoadError, "no such symbol"),
        policy("vp-error", TpStateError),
        policy("vp-partial", TpStatePartiallyEnabled),
        policy("vp-disabled", TpStateDisabled),
        policy("vp-skipped", TpStateSkipped),
        policy("vp-unknown", TpStateUnknown),
        with_error("vp-enabled-with-error", TpStateEnabled, "one hook failed"),
        policy("vp-twice", TpStateEnabled),
        policy("vp-twice", TpStateEnabled),
        // Not the agent's: another name, another domain, a namespace.
        policy("someone-elses", TpStateEnabled),
        TracingPolicyStatus {
            domain: "kubernetes".into(),
            ..policy("vp-other-domain", TpStateEnabled)
        },
        TracingPolicyStatus {
            namespace: "prod".into(),
            ..policy("vp-namespaced", TpStateEnabled)
        },
    ];

    let instances = t.worker.instances().await.unwrap();
    let status = |name: &str| instances[name].status.clone();
    let error = |text: &str| InstanceStatus::Error(text.into());
    assert_eq!(status("vp-enabled"), InstanceStatus::Enabled);
    assert_eq!(status("vp-loading"), InstanceStatus::Loading);
    assert_eq!(status("vp-unloading"), InstanceStatus::Loading);
    assert_eq!(status("vp-load-error"), error("no such symbol"));
    assert_eq!(status("vp-error"), error("error"));
    assert_eq!(status("vp-partial"), error("partially enabled"));
    assert_eq!(status("vp-disabled"), error("disabled"));
    assert_eq!(status("vp-skipped"), error("skipped"));
    assert_eq!(status("vp-unknown"), error("unknown state"));
    assert_eq!(status("vp-enabled-with-error"), error("one hook failed"));
    assert_eq!(status("vp-twice"), error("more than one policy is named vp-twice"));
    assert_eq!(instances.len(), 11);

    // A tracing policy is host-wide: one target, attached only when enabled. Never armed.
    assert_eq!((instances["vp-enabled"].attached, instances["vp-enabled"].targets), (1, 1));
    assert_eq!((instances["vp-loading"].attached, instances["vp-loading"].targets), (0, 1));
    assert!(instances.values().all(|i| i.status != InstanceStatus::Armed));
}

#[tokio::test]
async fn remove_deletes_the_policy_and_an_absent_one_counts_as_removed() {
    let mut t = setup("");
    let instance = t.instance("vp-a", TRACING_POLICY);
    t.worker.load(&instance).await.unwrap();

    t.worker.remove("vp-a").await.unwrap();
    assert_eq!(t.daemon().deleted, ["vp-a"]);
    assert!(t.daemon().policies.is_empty());

    // Not loaded: the daemon refuses, and that still counts as removed.
    t.worker.remove("vp-a").await.unwrap();
    t.worker.remove("vp-never-loaded").await.unwrap();

    // Still loaded after a failed delete: that is an error.
    t.worker.load(&instance).await.unwrap();
    t.daemon().delete_fails = true;
    let error = format!("{:#}", t.worker.remove("vp-a").await.unwrap_err());
    assert_eq!(error, "DeleteTracingPolicy: cannot unload");
    assert_eq!(t.daemon().policies.len(), 1);
}

#[tokio::test]
async fn holds_reads_the_capability_the_fact_names() {
    let mut t = setup("");
    assert!(t.worker.holds(&When::new()).await.unwrap(), "no fact, no question");

    t.daemon().regs_change = Some(Some(true));
    assert!(t.worker.holds(&regs_change(true)).await.unwrap());
    assert!(!t.worker.holds(&regs_change(false)).await.unwrap());
    t.daemon().regs_change = Some(Some(false));
    assert!(!t.worker.holds(&regs_change(true)).await.unwrap());
    assert!(t.worker.holds(&regs_change(false)).await.unwrap());

    // Not reported, or reported without a value: unknown, which is an error and not a "no".
    for unknown in [None, Some(None)] {
        t.daemon().regs_change = unknown;
        assert!(t.worker.holds(&regs_change(false)).await.is_err());
    }

    t.daemon().regs_change = Some(Some(true));
    let text = When::from([(FACT_UPROBE_REGS_CHANGE.to_owned(), FactValue::Text("yes".into()))]);
    assert!(t.worker.holds(&text).await.is_err());
    let other = When::from([("tetragon.something_else".to_owned(), FactValue::Bool(true))]);
    let error = format!("{:#}", t.worker.holds(&other).await.unwrap_err());
    assert!(error.contains("is not a fact the tetragon worker knows"), "{error}");
}

#[tokio::test]
async fn the_worker_connects_on_demand_and_reconnects() {
    let dir = common::temp_dir("tetragon");
    let socket = dir.join("tetragon.sock");
    let daemon = Arc::new(Mutex::new(Daemon::default()));
    let mut worker = TetragonWorker::with(socket.clone(), PathBuf::new());

    // Tetragon is not running yet.
    let error = format!("{:#}", worker.instances().await.unwrap_err());
    assert!(error.contains("tetragon.sock"), "{error}");

    // It starts after the agent: the same worker now answers.
    let server = start(&socket, &daemon);
    daemon.lock().unwrap().policies = vec![policy("vp-a", TracingPolicyState::TpStateEnabled)];
    assert_eq!(worker.instances().await.unwrap().len(), 1);
    assert_eq!(worker.instances().await.unwrap().len(), 1);
    assert_eq!(daemon.lock().unwrap().connections, 1, "one connection is reused");

    // It stops, then comes back.
    server.stop().await;
    assert!(worker.instances().await.is_err());
    let _server = start(&socket, &daemon);
    assert_eq!(worker.instances().await.unwrap().len(), 1);
    assert_eq!(daemon.lock().unwrap().connections, 2);
}

/// The patch manager with the real Tetragon worker and the example package, end to end.
#[tokio::test]
async fn a_policy_loads_switches_and_unloads_tracing_policies() {
    let dir = common::temp_dir("tetragon");
    let socket = dir.join("tetragon.sock");
    let daemon = Arc::new(Mutex::new(Daemon {
        regs_change: Some(Some(true)),
        ..Daemon::default()
    }));
    let server = start(&socket, &daemon);
    // The example packages are laid out like a storage directory.
    let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("cve-examples");
    let mut manager = PatchManager::new(examples.clone());
    manager.register(Box::new(TetragonWorker::with(socket.clone(), PathBuf::from("/host"))));

    let set = |mode: &str| {
        parse(&format!(
            r#"{{"revision": 1, "packages": {{"{GCONV}": {{"{GCONV_PATCH}": {{"mode": "{mode}"}}}}}}}}"#
        ))
        .unwrap()
    };
    let names = |daemon: &Arc<Mutex<Daemon>>| -> Vec<String> {
        daemon.lock().unwrap().policies.iter().map(|p| p.name.clone()).collect()
    };
    macro_rules! assignment {
        () => {
            &manager.packages[GCONV].assignments[GCONV_PATCH]
        };
    }

    // Install in monitor mode: one tracing policy, from the monitor file.
    manager.set_policy(set("monitor")).await;
    let assignment = assignment!();
    assert_eq!((assignment.phase, assignment.reason), (Phase::Stable, Reason::Install));
    let monitor = assignment.active.clone().unwrap();
    assert_eq!(monitor.variant, "override");
    assert_eq!(monitor.file, examples.join(GCONV).join("artifacts/observe-gconv.yaml"));
    assert_eq!(names(&daemon), [monitor.name.clone()]);
    {
        let daemon = daemon.lock().unwrap();
        let sent: serde_yaml_ng::Value = serde_yaml_ng::from_str(&daemon.added[0].0).unwrap();
        assert_eq!(sent["metadata"]["name"], monitor.name.as_str());
        assert_eq!(
            sent["spec"]["uprobes"][0]["path"],
            "/host/usr/lib/x86_64-linux-gnu/gconv/ISO-2022-CN-EXT.so"
        );
        assert_eq!(sent["spec"]["uprobes"][0]["selectors"][0]["matchActions"][0]["action"], "Post");
    }

    // Promote: the enforce policy is added, then the monitor one is deleted.
    manager.set_policy(set("enforce")).await;
    let assignment = assignment!();
    assert_eq!((assignment.phase, assignment.reason), (Phase::Stable, Reason::Promote));
    let enforce = assignment.active.clone().unwrap();
    assert_eq!(enforce.file, examples.join(GCONV).join("artifacts/override-gconv.yaml"));
    assert_eq!(names(&daemon), [enforce.name.clone()]);
    assert_eq!(daemon.lock().unwrap().deleted, [monitor.name.clone()]);

    // Tetragon reports it can no longer change registers: the other variant is selected.
    daemon.lock().unwrap().regs_change = Some(Some(false));
    manager.check().await;
    let assignment = assignment!();
    assert_eq!((assignment.phase, assignment.reason), (Phase::Stable, Reason::Reselect));
    let kill = assignment.active.clone().unwrap();
    assert_eq!(kill.variant, "kill");
    assert_eq!(names(&daemon), [kill.name.clone()]);

    // Tetragon stops: missing information. Nothing is forgotten.
    server.stop().await;
    manager.set_policy(set("monitor")).await;
    let assignment = assignment!();
    assert_eq!(assignment.phase, Phase::Unresolved);
    assert!(
        assignment.error.as_ref().unwrap().starts_with("the tetragon worker cannot be reached"),
        "{:?}",
        assignment.error
    );
    assert_eq!(assignment.active.as_ref().unwrap().name, kill.name);

    // Tetragon is back: the rollback happens.
    let _server = start(&socket, &daemon);
    manager.check().await;
    let assignment = assignment!();
    assert_eq!((assignment.phase, assignment.reason), (Phase::Stable, Reason::Rollback));
    assert_eq!(names(&daemon), [monitor.name.clone()]);

    // A candidate Tetragon cannot load: the switch fails, the active policy stays, and
    // the broken one is deleted.
    daemon.lock().unwrap().add_state =
        Some((TracingPolicyState::TpStateLoadError, "no such symbol".into()));
    manager.set_policy(set("enforce")).await;
    let assignment = assignment!();
    assert_eq!(assignment.phase, Phase::SwitchFailed);
    assert_eq!(assignment.error.as_deref(), Some("no such symbol"));
    assert_eq!(assignment.active.as_ref().unwrap().name, monitor.name);
    assert_eq!(names(&daemon), [monitor.name.clone()]);

    // The policy drops the patch: its tracing policy is deleted.
    daemon.lock().unwrap().add_state = None;
    manager
        .set_policy(parse(r#"{"revision": 2, "packages": {}}"#).unwrap())
        .await;
    assert!(manager.packages.is_empty());
    assert!(names(&daemon).is_empty());
}

#[tokio::test]
async fn a_relative_socket_path_is_taken_from_the_working_directory() {
    // The default storage directory is ./storage, so the default socket path is relative.
    let mut worker = TetragonWorker::with(PathBuf::from("no-such-dir/tetragon.sock"), PathBuf::new());
    let expected = std::env::current_dir().unwrap().join("no-such-dir/tetragon.sock");
    let error = format!("{:#}", worker.instances().await.unwrap_err());
    assert!(
        error.starts_with(&format!("Tetragon socket {}:", expected.display())),
        "{error}"
    );

    // And such a socket is really reached: serve one under the working directory.
    let dir = common::temp_dir("tetragon");
    let relative = dir.strip_prefix(std::env::current_dir().unwrap()).unwrap().join("t.sock");
    assert!(relative.is_relative());
    let daemon = Arc::new(Mutex::new(Daemon::default()));
    let _server = start(&dir.join("t.sock"), &daemon);
    let mut worker = TetragonWorker::with(relative, PathBuf::new());
    assert!(worker.instances().await.unwrap().is_empty());
}
