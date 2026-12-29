//! The Tetragon worker: serves `worker: tetragon`. Its artifact is a tracing policy file,
//! which it loads into the Tetragon daemon over the daemon's local gRPC socket.
//!
//! | Contract    | Tetragon                                                         |
//! |-------------|------------------------------------------------------------------|
//! | `holds`     | `GetInfo`: reads the capability the fact names                   |
//! | `load`      | reads the file, sets the name, then `AddTracingPolicy`           |
//! | `remove`    | `DeleteTracingPolicy`                                            |
//! | `instances` | `ListTracingPolicies`, limited to the policies the agent loaded  |
//! | `attach`    | keeps the channel; a task sends it the events of `GetEvents`     |
//! | `health`    | connects if needed, then `GetVersion`                            |
//!
//! The counters of an instance are the ones Tetragon keeps in the kernel for its tracing
//! policy. They come with `ListTracingPolicies`.

mod client;
mod events;

pub use client::{api, TetragonClient};

use crate::assignment::Instance;
use crate::patch::{FactValue, When, WorkerKind};
use crate::worker::{
    Counters, Health, IncidentSender, InstanceState, InstanceStatus, Worker, WorkerHealth, HITS,
};
use anyhow::{bail, ensure, Context, Result};
use api::{TracingPolicyState, TracingPolicyStatus};
use events::Events;
use serde_yaml_ng::Value;
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

/// Tetragon keeps the policies added over gRPC in this domain.
const DOMAIN: &str = "grpc";

/// Every instance name starts with this (see `manager::instance_name`).
const NAME_PREFIX: &str = "vp-";

/// The one fact this worker answers: whether Tetragon can change registers in a uprobe.
pub const FACT_UPROBE_REGS_CHANGE: &str = "tetragon.uprobe_regs_change";

pub struct TetragonWorker {
    socket: PathBuf,
    /// Where Tetragon sees the host's files. Empty when it sees them as the host does.
    host_root: PathBuf,
    /// None until first needed, and again after any failed call.
    client: Option<TetragonClient>,
    /// Where its incidents go. None until the worker is registered.
    incidents: Option<IncidentSender>,
    /// Reads the events of the tracing policies the agent loaded and sends them to
    /// `incidents`. None until Tetragon first says what it holds.
    events: Option<Events>,
}

impl TetragonWorker {
    /// `TETRAGON_SOCKET` names the socket; the default is `<storage>/tetragon/tetragon.sock`.
    /// `TETRAGON_HOST_ROOT` names where Tetragon sees the host's files. The default socket is
    /// the one of the bundled Docker launcher, which mounts the host under `/host`; an explicit
    /// socket is taken to be a native daemon with no prefix.
    pub fn new(storage: &Path) -> Self {
        let (socket, default_root) =
            match std::env::var_os("TETRAGON_SOCKET").filter(|s| !s.is_empty()) {
                Some(path) => (PathBuf::from(path), PathBuf::new()),
                None => (
                    storage.join("tetragon/tetragon.sock"),
                    PathBuf::from("/host"),
                ),
            };
        let host_root = std::env::var_os("TETRAGON_HOST_ROOT")
            .map(PathBuf::from)
            .unwrap_or(default_root);
        Self::with(socket, host_root)
    }

    pub fn with(socket: PathBuf, host_root: PathBuf) -> Self {
        Self {
            // A unix:// address has no notion of a working directory: a relative path would be
            // looked up from the filesystem root. The default storage, ./storage, is relative.
            socket: std::path::absolute(&socket).unwrap_or(socket),
            host_root,
            client: None,
            incidents: None,
            events: None,
        }
    }

    /// Connect when there is no connection, so Tetragon may start or restart after the agent.
    async fn client(&mut self) -> Result<&mut TetragonClient> {
        if self.client.is_none() {
            // Only the message: the gRPC status code adds nothing here.
            let mut client = TetragonClient::connect(&self.socket).await.map_err(|status| {
                anyhow::anyhow!(
                    "Tetragon socket {}: {}",
                    self.socket.display(),
                    status.message()
                )
            })?;
            let version = client
                .get_version()
                .await
                .map_err(|status| anyhow::anyhow!("GetVersion: {}", status.message()))?;
            log::info!(
                "connected to Tetragon {version} at {}",
                self.socket.display()
            );
            self.client = Some(client);
        }
        Ok(self.client.as_mut().expect("connected above"))
    }

    /// Drop the connection after a failed call, so that the next call connects again.
    fn checked<T>(&mut self, result: Result<T, tonic::Status>, call: &str) -> Result<T> {
        if result.is_err() {
            self.client = None;
        }
        result.map_err(|status| anyhow::anyhow!("{call}: {}", status.message()))
    }

    async fn list(&mut self) -> Result<Vec<TracingPolicyStatus>> {
        let result = self.client().await?.list_tracing_policies().await;
        let policies = self.checked(result, "ListTracingPolicies")?;
        // Only what this agent loaded: its domain, host level, its name prefix.
        Ok(policies
            .into_iter()
            .filter(|policy| {
                policy.domain == DOMAIN
                    && policy.namespace.is_empty()
                    && policy.name.starts_with(NAME_PREFIX)
            })
            .collect())
    }
}

/// The tracing policy to send for `instance`: the file, with the two changes the agent makes.
fn render(content: &[u8], name: &str, host_root: &Path) -> Result<String> {
    // One tracing policy per file: more than one YAML document is refused here.
    let mut policy: Value = serde_yaml_ng::from_slice(content).context("invalid YAML")?;
    ensure!(
        policy["apiVersion"] == "cilium.io/v1alpha1"
            && policy["kind"] == "TracingPolicy"
            && (policy["metadata"]["namespace"].is_null() || policy["metadata"]["namespace"] == "")
            && policy["spec"].is_mapping(),
        "expected a host-level TracingPolicy"
    );
    // 1. The name belongs to the agent.
    policy["metadata"]["name"] = Value::String(name.to_owned());
    // 2. A Tetragon in a container sees the host's files under its own root.
    prefix_uprobe_paths(&mut policy, host_root)?;
    Ok(serde_yaml_ng::to_string(&policy)?)
}

fn prefix_uprobe_paths(policy: &mut Value, root: &Path) -> Result<()> {
    if root.as_os_str().is_empty() || policy["spec"]["uprobes"].is_null() {
        return Ok(());
    }
    ensure!(root.is_absolute(), "TETRAGON_HOST_ROOT must be absolute");
    let probes = policy["spec"]["uprobes"]
        .as_sequence_mut()
        .context("expected a list of uprobes")?;
    for probe in probes {
        let path = Path::new(probe["path"].as_str().context("missing uprobe path")?);
        ensure!(
            path.is_absolute() && !path.components().any(|c| c == Component::ParentDir),
            "expected an absolute host uprobe path without '..': {}",
            path.display()
        );
        let prefixed = root.join(path.strip_prefix("/")?);
        probe["path"] = Value::String(
            prefixed
                .to_str()
                .context("invalid UTF-8 uprobe path")?
                .to_owned(),
        );
    }
    Ok(())
}

/// Anything short of fully enabled is an error, because a patch must be a complete mitigation.
fn status(policy: &TracingPolicyStatus) -> InstanceStatus {
    use TracingPolicyState::*;
    let reason = |fallback: &str| {
        InstanceStatus::Error(if policy.error.is_empty() {
            fallback.to_owned()
        } else {
            policy.error.clone()
        })
    };
    match policy.state() {
        TpStateEnabled if policy.error.is_empty() => InstanceStatus::Enabled,
        TpStateEnabled => reason("enabled with an error"),
        TpStateLoading | TpStateUnloading => InstanceStatus::Loading,
        TpStateLoadError => reason("load error"),
        TpStateError => reason("error"),
        TpStatePartiallyEnabled => reason("partially enabled"),
        TpStateDisabled => reason("disabled"),
        TpStateSkipped => reason("skipped"),
        TpStateUnknown => reason("unknown state"),
    }
}

/// What Tetragon counted for the tracing policy. Empty when Tetragon gives no counts.
///
/// `hits` is the number of events posted: Tetragon counts an event after rate limiting and
/// only when it was written, so it is a lower bound. `override` and `signal` are exact.
fn counters(policy: &TracingPolicyStatus) -> Counters {
    let Some(counted) = policy.stats.as_ref().and_then(|stats| stats.action_counters.as_ref())
    else {
        return Counters::new();
    };
    [
        (HITS, counted.post),
        ("override", counted.r#override),
        ("signal", counted.signal),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_owned(), value))
    .collect()
}

#[tonic::async_trait]
impl Worker for TetragonWorker {
    fn kind(&self) -> WorkerKind {
        WorkerKind::Tetragon
    }

    async fn holds(&mut self, facts: &When) -> Result<bool> {
        for (fact, required) in facts {
            match fact.as_str() {
                FACT_UPROBE_REGS_CHANGE => {
                    let FactValue::Bool(required) = required else {
                        bail!("{fact} is true or false");
                    };
                    let result = self
                        .client()
                        .await?
                        .probe_enabled("uprobe_regs_change")
                        .await;
                    if self.checked(result, "GetInfo")? != *required {
                        return Ok(false);
                    }
                }
                _ => bail!("{fact} is not a fact the tetragon worker knows"),
            }
        }
        Ok(true)
    }

    async fn load(&mut self, instance: &Instance) -> Result<()> {
        ensure!(
            instance.options.is_null(),
            "the tetragon worker takes no options"
        );
        let content = std::fs::read(&instance.file)
            .with_context(|| format!("read {}", instance.file.display()))?;
        let yaml = render(&content, &instance.name, &self.host_root)
            .with_context(|| format!("tracing policy {}", instance.file.display()))?;
        let result = self.client().await?.add_tracing_policy(yaml, DOMAIN).await;
        self.checked(result, "AddTracingPolicy")?;
        log::info!("added tracing policy {}", instance.name);
        Ok(())
    }

    async fn remove(&mut self, name: &str) -> Result<()> {
        let result = self
            .client()
            .await?
            .delete_tracing_policy(name, DOMAIN)
            .await;
        match self.checked(result, "DeleteTracingPolicy") {
            Ok(()) => {
                log::info!("deleted tracing policy {name}");
                Ok(())
            }
            // An instance that is not loaded counts as removed.
            Err(err) => {
                let loaded = self.list().await.context("after a failed delete")?;
                ensure!(loaded.iter().all(|policy| policy.name != name), "{err:#}");
                Ok(())
            }
        }
    }

    async fn instances(&mut self) -> Result<BTreeMap<String, InstanceState>> {
        let mut instances = BTreeMap::new();
        for policy in self.list().await? {
            let state = match status(&policy) {
                InstanceStatus::Enabled => InstanceState {
                    status: InstanceStatus::Enabled,
                    attached: 1,
                    targets: 1,
                    counters: counters(&policy),
                },
                // A tracing policy is host-wide: one target, and it is not attached yet.
                status => InstanceState {
                    status,
                    attached: 0,
                    targets: 1,
                    counters: counters(&policy),
                },
            };
            let ambiguous = InstanceState {
                status: InstanceStatus::Error(format!("more than one policy is named {}", policy.name)),
                attached: 0,
                targets: 1,
                counters: Counters::new(),
            };
            instances
                .entry(policy.name)
                .and_modify(|entry| *entry = ambiguous)
                .or_insert(state);
        }
        // The events to read are those of the tracing policies Tetragon holds for the agent.
        // Without a channel to send them to, none are read.
        if let Some(incidents) = &self.incidents {
            let (socket, host_root) = (&self.socket, &self.host_root);
            self.events
                .get_or_insert_with(|| {
                    Events::start(socket.clone(), host_root.clone(), incidents.clone())
                })
                .watch(instances.keys().cloned().collect());
        }
        Ok(instances)
    }

    fn attach(&mut self, incidents: IncidentSender) {
        // A task that reads for an earlier channel stops here.
        self.events = None;
        self.incidents = Some(incidents);
    }

    /// Healthy when Tetragon answers `GetVersion`; otherwise unreachable. Never degraded.
    async fn health(&mut self) -> WorkerHealth {
        let version = match self.client().await {
            Ok(client) => {
                let result = client.get_version().await;
                self.checked(result, "GetVersion")
            }
            Err(err) => Err(err),
        };
        let socket = self.socket.display();
        match version {
            Ok(version) => WorkerHealth {
                health: Health::Healthy,
                description: format!("Tetragon {version}, socket {socket}"),
            },
            Err(err) => WorkerHealth {
                health: Health::Unreachable(format!("{err:#}")),
                description: format!("socket {socket}"),
            },
        }
    }
}
