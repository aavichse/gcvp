//! A worker: what loads instances on the host and answers the facts variants depend on.
//!
//! The patch manager talks to every worker through this interface, so a new worker changes
//! nothing in the chain, the assignment or the flow. A worker receives the instance, never the
//! patch: the patch manager resolves the variant, the mode and the file once.

use crate::assignment::Instance;
use crate::patch::{When, WorkerKind};
use anyhow::Result;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::SystemTime;
use tokio::sync::mpsc;

/// The counters of one instance, by name. `hits` is how many times it was hit; the other
/// names are the worker's own.
pub type Counters = BTreeMap<String, u64>;

/// The counter every worker reports.
pub const HITS: &str = "hits";

/// What a worker reports for one instance it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstanceStatus {
    /// Accepted; still attaching to at least one target.
    Loading,
    /// Ready, and there is no target on the host yet.
    Armed,
    /// Attached to every current target; new targets are covered as they appear.
    Enabled,
    /// Rejected, or failed on at least one target.
    Error(String),
}

impl InstanceStatus {
    /// Enabled or Armed. A switch completes when the candidate is in effect.
    pub fn in_effect(&self) -> bool {
        matches!(self, InstanceStatus::Enabled | InstanceStatus::Armed)
    }
}

/// The status of an instance, its coverage: attached to `attached` of `targets` targets, and
/// its counters. A host-wide worker has a single target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstanceState {
    pub status: InstanceStatus,
    pub attached: u32,
    pub targets: u32,
    /// What the instance counted since it was loaded.
    pub counters: Counters,
}

/// A process, as a worker saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    pub pid: Option<u32>,
    pub uid: Option<u32>,
    pub binary: String,
}

/// One hit, as the worker saw it. The worker sends only the name of the instance: the patch
/// manager finds the patch from it and adds the rest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Incident {
    /// The name of the instance that raised it.
    pub instance: String,
    pub time: SystemTime,
    /// What the instance did, in the worker's words.
    pub action: String,
    pub process: Option<ProcessInfo>,
    pub parent: Option<ProcessInfo>,
    /// Where it was hit, in the worker's words.
    pub detail: BTreeMap<String, String>,
}

/// The health a worker reports for itself. Each worker decides what healthy means for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Health {
    /// It can be reached and can load.
    Healthy,
    /// It works, with a stated limitation.
    Degraded(String),
    /// It cannot be used now. Its patches are Unresolved.
    Unreachable(String),
}

impl Health {
    pub fn name(&self) -> &'static str {
        match self {
            Health::Healthy => "Healthy",
            Health::Degraded(_) => "Degraded",
            Health::Unreachable(_) => "Unreachable",
        }
    }

    /// Why it is Degraded or Unreachable.
    pub fn reason(&self) -> Option<&str> {
        match self {
            Health::Healthy => None,
            Health::Degraded(reason) | Health::Unreachable(reason) => Some(reason),
        }
    }
}

/// A worker's health, and one line it writes about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerHealth {
    pub health: Health,
    pub description: String,
}

/// How many incidents the incident channel holds.
pub const INCIDENT_CHANNEL: usize = 1024;

/// The reading end of the incident channel: each incident with the kind of its worker.
pub type IncidentReceiver = mpsc::Receiver<(WorkerKind, Incident)>;

/// The sending end of the incident channel, as one worker holds it. Every worker sends to the
/// same channel, and the patch manager is its only reader.
#[derive(Debug, Clone)]
pub struct IncidentSender {
    kind: WorkerKind,
    channel: mpsc::Sender<(WorkerKind, Incident)>,
    /// How many incidents found the channel full.
    dropped: Arc<AtomicU64>,
}

impl IncidentSender {
    /// A sender for the worker of this kind.
    pub fn new(kind: WorkerKind, channel: mpsc::Sender<(WorkerKind, Incident)>) -> Self {
        Self {
            kind,
            channel,
            dropped: Arc::default(),
        }
    }

    /// Send one incident. It never waits: when the channel is full, the incident is dropped
    /// and counted, so a flood can stall neither the worker nor the patch manager.
    pub fn send(&self, incident: Incident) {
        if self.channel.try_send((self.kind, incident)).is_err()
            && self.dropped.fetch_add(1, Ordering::Relaxed) == 0
        {
            log::warn!(
                "the incident channel is full: incidents of the {} worker are dropped. `get-status` counts them",
                self.kind.name()
            );
        }
    }

    /// How many incidents of this worker found the channel full.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

#[tonic::async_trait]
pub trait Worker: Send {
    /// The `worker` value of the variants it serves.
    fn kind(&self) -> WorkerKind;

    /// Whether the facts hold. They are facts of its own namespace. An error means a fact
    /// could not be read, which is not a "no".
    async fn holds(&mut self, facts: &When) -> Result<bool>;

    /// Load the instance.
    async fn load(&mut self, instance: &Instance) -> Result<()>;

    /// Stop the instance called `name` from being in effect and release it. An instance that
    /// is not loaded counts as removed.
    async fn remove(&mut self, name: &str) -> Result<()>;

    /// Every instance it holds, by name, with its status, coverage and counters. An instance
    /// that is absent from a successful answer is not loaded.
    async fn instances(&mut self) -> Result<BTreeMap<String, InstanceState>>;

    /// Take the channel it sends its incidents to. Called once, when the worker is
    /// registered. The worker sends each incident as soon as it has it.
    fn attach(&mut self, incidents: IncidentSender);

    /// Its health now. The patch manager asks this first on every check, and does not call
    /// an unreachable worker again in that check.
    async fn health(&mut self) -> WorkerHealth;
}
