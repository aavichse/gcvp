//! A worker: what loads instances on the host and answers the facts variants depend on.
//!
//! The patch manager talks to every worker through this interface, so a new worker changes
//! nothing in the chain, the assignment or the flow. A worker receives the instance, never the
//! patch: the patch manager resolves the variant, the mode and the file once.

use crate::assignment::Instance;
use crate::patch::{When, WorkerKind};
use anyhow::Result;
use std::collections::BTreeMap;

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

/// The status of an instance, and its coverage: attached to `attached` of `targets` targets.
/// A host-wide worker has a single target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstanceState {
    pub status: InstanceStatus,
    pub attached: u32,
    pub targets: u32,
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

    /// Every instance it holds, by name. An instance that is absent from a successful answer
    /// is not loaded.
    async fn instances(&mut self) -> Result<BTreeMap<String, InstanceState>>;

    /// Its health now. The patch manager asks this first on every check, and does not call
    /// an unreachable worker again in that check.
    async fn health(&mut self) -> WorkerHealth;
}
