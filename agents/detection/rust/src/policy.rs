//! Process-wide VP commands shared by CJR and gRPC.

use anyhow::{ensure, Result};
use std::collections::{BTreeMap, HashSet};
use std::sync::LazyLock;
use tokio::sync::watch;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Monitor,
    Enforce,
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct VpPolicy {
    pub packages: Vec<String>,
    /// Per-package overrides for manifests with separate mode variants.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub modes: BTreeMap<String, Mode>,
}

// Keep the latest complete assignment, even while the worker is busy or starting.
static POLICY: LazyLock<watch::Sender<VpPolicy>> =
    LazyLock::new(|| watch::Sender::new(VpPolicy::default()));

pub(crate) fn subscribe() -> watch::Receiver<VpPolicy> {
    POLICY.subscribe()
}

pub fn current_policy() -> VpPolicy {
    POLICY.borrow().clone()
}

/// Replace the desired assignment. Package validation and application run
/// asynchronously in the patch manager, including withdrawal on an empty list.
pub fn apply_policy(policy: VpPolicy) -> Result<()> {
    if !policy.modes.is_empty() {
        let assigned: HashSet<_> = policy.packages.iter().collect();
        ensure!(
            policy.modes.keys().all(|id| assigned.contains(id)),
            "mode override for an unassigned package"
        );
    }
    log::info!("Received VP policy: {} packages", policy.packages.len());
    for id in &policy.packages {
        log::info!("package={}", id.escape_debug());
    }
    POLICY.send_replace(policy);
    Ok(())
}

#[cfg(test)]
#[path = "../tests/unit/policy.rs"]
mod tests;
