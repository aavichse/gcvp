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
use darust::worker::{
    Counters, Incident, IncidentReceiver, IncidentSender, InstanceStatus, ProcessInfo, Worker,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::net::UnixListener;
use tokio::sync::{mpsc, oneshot};
use tokio_stream::wrappers::{ReceiverStream, UnixListenerStream};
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
    /// The names every event stream was opened for, in order.
    subscriptions: Vec<Vec<String>>,
    /// The open event streams, each with the names it is filtered to.
    streams: Vec<(Vec<String>, EventStream)>,
}

/// Where the fake daemon writes the events of one stream.
type EventStream = mpsc::Sender<Result<GetEventsResponse, Status>>;

impl Daemon {
    /// Send an event to the streams that are open for the tracing policy called `name`.
    fn emit(&mut self, name: &str, event: get_events_response::Event, seconds: i64) {
        let response = GetEventsResponse {
            event: Some(event),
            time: Some(EventTime { seconds, nanos: 500_000_000 }),
        };
        // A stream whose reader is gone is closed.
        self.streams.retain(|(names, stream)| {
            !names.iter().any(|n| n == name) || stream.try_send(Ok(response.clone())).is_ok()
        });
    }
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

    type GetEventsStream = ReceiverStream<Result<GetEventsResponse, Status>>;

    async fn get_events(
        &self,
        request: Request<GetEventsRequest>,
    ) -> Result<Response<Self::GetEventsStream>, Status> {
        let names: Vec<String> = request
            .into_inner()
            .allow_list
            .into_iter()
            .flat_map(|filter| filter.policy_names)
            .collect();
        let (stream, events) = mpsc::channel(64);
        let mut daemon = self.0.lock().unwrap();
        daemon.subscriptions.push(names.clone());
        daemon.streams.push((names, stream));
        Ok(Response::new(ReceiverStream::new(events)))
    }
}

/// A running fake daemon. Its state outlives it, so a restart keeps the policies.
struct Server {
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
    socket: PathBuf,
    daemon: Arc<Mutex<Daemon>>,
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
        daemon: daemon.clone(),
    }
}

impl Server {
    /// Close every connection and remove the socket, as when Tetragon stops.
    async fn stop(self) {
        // The event streams end with the daemon.
        self.daemon.lock().unwrap().streams.clear();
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

/// Wait until the daemon has been asked for `count` event streams, and give their names.
async fn subscriptions(daemon: &Arc<Mutex<Daemon>>, count: usize) -> Vec<Vec<String>> {
    for _ in 0..500 {
        let subscriptions = daemon.lock().unwrap().subscriptions.clone();
        if subscriptions.len() >= count {
            return subscriptions;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the worker did not open event stream number {count}");
}

/// Give the worker an incident channel, as the patch manager does when it registers it.
fn attach(worker: &mut TetragonWorker) -> IncidentReceiver {
    let (channel, incidents) = mpsc::channel(64);
    worker.attach(IncidentSender::new(WorkerKind::Tetragon, channel));
    incidents
}

/// Wait until the worker has sent `count` incidents to its channel.
async fn incidents(channel: &mut IncidentReceiver, count: usize) -> Vec<Incident> {
    let mut incidents = Vec::new();
    while incidents.len() < count {
        match tokio::time::timeout(Duration::from_secs(5), channel.recv()).await {
            Ok(Some((kind, incident))) => {
                assert_eq!(kind, WorkerKind::Tetragon);
                incidents.push(incident);
            }
            _ => panic!("expected {count} incident(s), the worker sent {incidents:?}"),
        }
    }
    incidents
}

fn a_process(pid: u32, binary: &str) -> Option<Process> {
    Some(Process {
        exec_id: format!("exec-{pid}"),
        pid: Some(UInt32Value { value: pid }),
        uid: Some(UInt32Value { value: 1000 }),
        binary: binary.into(),
    })
}

/// A call into the gconv module, as Tetragon reports it for the tracing policy `name`.
fn gconv_event(name: &str, action: KprobeAction, pid: u32) -> get_events_response::Event {
    get_events_response::Event::ProcessUprobe(ProcessUprobe {
        process: a_process(pid, "/usr/bin/iconv"),
        parent: a_process(1, "/usr/bin/bash"),
        path: "/host/usr/lib/x86_64-linux-gnu/gconv/ISO-2022-CN-EXT.so".into(),
        symbol: "gconv".into(),
        policy_name: name.into(),
        action: action as i32,
    })
}

fn counted(counters: &[(&str, u64)]) -> Counters {
    counters.iter().map(|(name, value)| ((*name).to_owned(), *value)).collect()
}

fn stats(post: u64, signal: u64, overridden: u64) -> Option<TracingPolicyStats> {
    Some(TracingPolicyStats {
        action_counters: Some(TracingPolicyActionCounters {
            post,
            signal,
            r#override: overridden,
        }),
    })
}

#[tokio::test]
async fn instances_carry_the_counters_tetragon_keeps() {
    use TracingPolicyState::*;
    let mut t = setup("");
    t.daemon().policies = vec![
        TracingPolicyStatus {
            stats: stats(214, 2, 3),
            ..policy("vp-counted", TpStateEnabled)
        },
        TracingPolicyStatus {
            stats: stats(0, 0, 0),
            ..policy("vp-quiet", TpStateEnabled)
        },
        // A Tetragon that gives no counts.
        policy("vp-uncounted", TpStateEnabled),
        TracingPolicyStatus {
            stats: stats(1, 0, 0),
            ..policy("vp-loading", TpStateLoading)
        },
    ];

    let instances = t.worker.instances().await.unwrap();
    assert_eq!(
        instances["vp-counted"].counters,
        counted(&[("hits", 214), ("override", 3), ("signal", 2)])
    );
    assert_eq!(
        instances["vp-quiet"].counters,
        counted(&[("hits", 0), ("override", 0), ("signal", 0)])
    );
    assert!(instances["vp-uncounted"].counters.is_empty());
    assert_eq!(instances["vp-loading"].counters["hits"], 1);
}

#[tokio::test]
async fn the_events_of_the_loaded_tracing_policies_become_incidents() {
    let mut t = setup("/host");
    let mut channel = attach(&mut t.worker);

    t.daemon().policies = vec![
        policy("vp-monitor", TracingPolicyState::TpStateEnabled),
        policy("vp-enforce", TracingPolicyState::TpStateEnabled),
        policy("someone-elses", TracingPolicyState::TpStateEnabled),
    ];
    t.worker.instances().await.unwrap();
    // The stream is filtered to the tracing policies the agent loaded.
    assert_eq!(subscriptions(&t.daemon, 1).await, [["vp-enforce", "vp-monitor"]]);

    t.daemon().emit("vp-monitor", gconv_event("vp-monitor", KprobeAction::Post, 4312), 1_830_000_000);
    t.daemon().emit("vp-enforce", gconv_event("vp-enforce", KprobeAction::Override, 4377), 1_830_000_300);
    let kprobe = |action: KprobeAction, return_action: KprobeAction| {
        get_events_response::Event::ProcessKprobe(ProcessKprobe {
            process: a_process(5000, "/usr/bin/fio"),
            parent: None,
            function_name: "__x64_sys_io_uring_register".into(),
            action: action as i32,
            policy_name: "vp-enforce".into(),
            return_action: return_action as i32,
        })
    };
    t.daemon().emit("vp-enforce", kprobe(KprobeAction::Sigkill, KprobeAction::Unknown), 1_830_000_301);
    // An override that Tetragon applies on return.
    t.daemon().emit("vp-enforce", kprobe(KprobeAction::Post, KprobeAction::Override), 1_830_000_302);
    t.daemon().emit(
        "vp-enforce",
        get_events_response::Event::ProcessTracepoint(ProcessTracepoint {
            process: a_process(5001, "/usr/bin/fio"),
            parent: None,
            subsys: "io_uring".into(),
            event: "io_uring_register".into(),
            policy_name: "vp-enforce".into(),
            action: KprobeAction::Signal as i32,
        }),
        1_830_000_303,
    );

    // The worker pushes them: nobody asks.
    let incidents = incidents(&mut channel, 5).await;
    assert_eq!(incidents.len(), 5);
    let at = |seconds: u64| std::time::UNIX_EPOCH + Duration::new(seconds, 500_000_000);
    let detail = |fields: &[(&str, &str)]| -> BTreeMap<String, String> {
        fields.iter().map(|(name, value)| ((*name).to_owned(), (*value).to_owned())).collect()
    };
    let process = |pid: u32, binary: &str| {
        Some(ProcessInfo {
            pid: Some(pid),
            uid: Some(1000),
            binary: binary.into(),
        })
    };
    // The library is reported as the host sees it, without Tetragon's root.
    let gconv = detail(&[
        ("library", "/usr/lib/x86_64-linux-gnu/gconv/ISO-2022-CN-EXT.so"),
        ("symbol", "gconv"),
    ]);
    assert_eq!(
        incidents[0],
        Incident {
            instance: "vp-monitor".into(),
            time: at(1_830_000_000),
            action: "post".into(),
            process: process(4312, "/usr/bin/iconv"),
            parent: process(1, "/usr/bin/bash"),
            detail: gconv.clone(),
        }
    );
    assert_eq!(
        incidents[1],
        Incident {
            instance: "vp-enforce".into(),
            time: at(1_830_000_300),
            action: "override".into(),
            process: process(4377, "/usr/bin/iconv"),
            parent: process(1, "/usr/bin/bash"),
            detail: gconv,
        }
    );
    let actions: Vec<&str> = incidents.iter().map(|i| i.action.as_str()).collect();
    assert_eq!(actions, ["post", "override", "signal", "override", "signal"]);
    assert_eq!(incidents[2].detail, detail(&[("function", "__x64_sys_io_uring_register")]));
    assert_eq!(incidents[2].parent, None);
    assert_eq!(
        incidents[4].detail,
        detail(&[("subsystem", "io_uring"), ("event", "io_uring_register")])
    );

    // Each incident is sent once.
    assert!(channel.try_recv().is_err());
}

#[tokio::test]
async fn a_worker_without_a_channel_reads_no_events() {
    let mut t = setup("");
    t.daemon().policies = vec![policy("vp-a", TracingPolicyState::TpStateEnabled)];
    t.worker.instances().await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(t.daemon().subscriptions.is_empty());

    // Once it has one, the next listing opens the stream.
    let mut channel = attach(&mut t.worker);
    t.worker.instances().await.unwrap();
    assert_eq!(subscriptions(&t.daemon, 1).await, [["vp-a"]]);
    t.daemon().emit("vp-a", gconv_event("vp-a", KprobeAction::Post, 7), 1_830_000_000);
    assert_eq!(incidents(&mut channel, 1).await[0].instance, "vp-a");
}

#[tokio::test]
async fn the_event_stream_follows_the_tracing_policies_and_is_opened_again() {
    use TracingPolicyState::TpStateEnabled;
    common::init_logging();
    let dir = common::temp_dir("tetragon");
    let socket = dir.join("tetragon.sock");
    let daemon = Arc::new(Mutex::new(Daemon::default()));
    let server = start(&socket, &daemon);
    let mut worker = TetragonWorker::with(socket.clone(), PathBuf::new());
    let mut channel = attach(&mut worker);

    // No tracing policy of the agent: no stream, which would carry every event of the host.
    daemon.lock().unwrap().policies = vec![policy("someone-elses", TpStateEnabled)];
    worker.instances().await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(daemon.lock().unwrap().subscriptions.is_empty());

    daemon.lock().unwrap().policies = vec![policy("vp-a", TpStateEnabled)];
    worker.instances().await.unwrap();
    assert_eq!(subscriptions(&daemon, 1).await, [["vp-a"]]);

    // The same tracing policies: the stream stays.
    worker.instances().await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(daemon.lock().unwrap().subscriptions.len(), 1);

    // Another set: a new stream for exactly that set.
    daemon.lock().unwrap().policies =
        vec![policy("vp-a", TpStateEnabled), policy("vp-b", TpStateEnabled)];
    worker.instances().await.unwrap();
    let opened = subscriptions(&daemon, 2).await;
    assert_eq!(opened[1], ["vp-a", "vp-b"]);
    daemon.lock().unwrap().emit("vp-b", gconv_event("vp-b", KprobeAction::Post, 7), 1_830_000_000);
    assert_eq!(incidents(&mut channel, 1).await[0].instance, "vp-b");

    // Tetragon restarts: the stream is opened again without the worker being called.
    server.stop().await;
    let _server = start(&socket, &daemon);
    let opened = subscriptions(&daemon, 3).await;
    assert_eq!(opened[2], ["vp-a", "vp-b"]);
    daemon.lock().unwrap().emit("vp-a", gconv_event("vp-a", KprobeAction::Post, 8), 1_830_000_001);
    assert_eq!(incidents(&mut channel, 1).await[0].instance, "vp-a");
    // The break was logged. Other tests stop their daemon too, so the line is not unique.
    assert!(!common::logged("the Tetragon event stream ended: Tetragon closed it").is_empty());
}

/// The patch manager with the real Tetragon worker: a hit is reported under its patch.
#[tokio::test]
async fn a_hit_is_reported_under_its_patch() {
    let dir = common::temp_dir("tetragon");
    let socket = dir.join("tetragon.sock");
    let daemon = Arc::new(Mutex::new(Daemon {
        regs_change: Some(Some(true)),
        ..Daemon::default()
    }));
    let _server = start(&socket, &daemon);
    let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("cve-examples");
    let mut manager = PatchManager::new(examples);
    manager.register(Box::new(TetragonWorker::with(socket, PathBuf::from("/host"))));
    let patch_id = format!("{GCONV}/{GCONV_PATCH}");

    manager
        .set_policy(
            parse(&format!(
                r#"{{"revision": 1, "packages": {{"{GCONV}": {{"{GCONV_PATCH}": {{"mode": "enforce"}}}}}}}}"#
            ))
            .unwrap(),
        )
        .await;
    let name = manager.packages[GCONV].assignments[GCONV_PATCH].active.clone().unwrap().name;
    subscriptions(&daemon, 1).await;

    // One call into the module is failed: Tetragon counts it and posts an event.
    {
        let mut daemon = daemon.lock().unwrap();
        daemon.policies[0].stats = stats(1, 0, 1);
        daemon.emit(&name, gconv_event(&name, KprobeAction::Override, 4377), 1_830_000_000);
    }
    for _ in 0..500 {
        manager.check().await;
        if !manager.reports[&patch_id].incidents.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let report = &manager.reports[&patch_id];
    assert_eq!(report.records.len(), 1);
    let record = &report.records[0];
    assert_eq!((record.instance.name.as_str(), record.instance.mode), (name.as_str(), Mode::Enforce));
    assert_eq!(
        record.counters(),
        counted(&[("hits", 1), ("override", 1), ("signal", 0), ("binaries", 1)])
    );
    assert_eq!(report.incidents.len(), 1);
    let incident = &report.incidents[0];
    assert_eq!(incident.instance, record.instance);
    // The worker sent only the instance name: the patch manager added the rest.
    assert_eq!((incident.run, incident.sequence), (manager.run, 1));
    assert_eq!((incident.patch.as_str(), incident.worker), (patch_id.as_str(), WorkerKind::Tetragon));
    assert_eq!(manager.ring.after(0, None).incidents, [incident]);
    assert_eq!(incident.action, "override");
    assert_eq!(incident.process.as_ref().unwrap().binary, "/usr/bin/iconv");
    assert_eq!(
        incident.detail["library"],
        "/usr/lib/x86_64-linux-gnu/gconv/ISO-2022-CN-EXT.so"
    );
}
