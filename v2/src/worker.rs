//! A worker: what loads instances on the host and reads the host facts variants depend on.
//!
//! The patch manager talks to workers only through this interface. No worker is implemented
//! yet: the Tetragon worker is the next step, and the tests use a fake one.

use crate::patch::{When, WorkerKind};
use anyhow::Result;
use std::collections::BTreeMap;

/// What a worker reports for one instance it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstanceStatus {
    /// Accepted, not enabled yet.
    Loading,
    /// In effect.
    Enabled,
    /// Rejected or broken. It is not in effect.
    Error(String),
}

#[tonic::async_trait]
pub trait Worker: Send {
    /// The `worker` value of the variants it serves.
    fn kind(&self) -> WorkerKind;

    /// Whether the host facts in `when` hold. An error means a fact could not be read.
    async fn holds(&mut self, when: &When) -> Result<bool>;

    /// Load `tracing_policy` as the instance called `name`.
    async fn load(&mut self, name: &str, tracing_policy: &[u8]) -> Result<()>;

    /// Remove the instance called `name`. Removing one that is not loaded succeeds.
    async fn remove(&mut self, name: &str) -> Result<()>;

    /// Every instance this worker holds, by name. An instance that is absent from a successful
    /// answer is not loaded.
    async fn instances(&mut self) -> Result<BTreeMap<String, InstanceStatus>>;
}
