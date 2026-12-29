//! The operator's policy: which packages, which patches and which mode a host runs.
//!
//! ```json
//! {
//!   "revision": 1,
//!   "packages": {
//!     "CVE-2024-2961": {
//!       "block-gconv-module": { "mode": "monitor" }
//!     }
//!   }
//! }
//! ```

use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::sync::LazyLock;
use tokio::sync::watch;

// The latest accepted policy. A watch keeps only the newest value, which is what a complete
// desired state needs, and holds it while the VP thread is busy or not started yet.
static ACCEPTED: LazyLock<watch::Sender<Option<Policy>>> =
    LazyLock::new(|| watch::Sender::new(None));

/// Where the VP thread receives accepted policies.
pub(crate) fn subscribe() -> watch::Receiver<Option<Policy>> {
    ACCEPTED.subscribe()
}

/// How a selected patch acts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Monitor,
    Enforce,
}

impl Mode {
    pub fn name(self) -> &'static str {
        match self {
            Mode::Monitor => "monitor",
            Mode::Enforce => "enforce",
        }
    }
}

/// What the policy asks for one patch.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchSelection {
    pub mode: Mode,
    /// Names the variant. When absent, the agent selects it from host facts.
    #[serde(default)]
    pub variant: Option<String>,
}

/// The whole desired state of a host. A newer revision replaces it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub revision: u64,
    /// Package ID, then patch name, then what is asked for that patch.
    pub packages: BTreeMap<String, BTreeMap<String, PatchSelection>>,
}

impl Policy {
    fn validate(&self) -> Result<()> {
        for (package, patches) in &self.packages {
            ensure!(!package.trim().is_empty(), "empty package ID");
            ensure!(!patches.is_empty(), "package {package} lists no patch");
            for (patch, selection) in patches {
                ensure!(!patch.trim().is_empty(), "empty patch name in {package}");
                if let Some(variant) = &selection.variant {
                    ensure!(
                        !variant.trim().is_empty(),
                        "empty variant name for {package}/{patch}"
                    );
                }
            }
        }
        Ok(())
    }
}

/// Read a policy from its JSON text. The result is valid: every package lists at least one
/// patch and no name is empty.
pub fn parse(json: &str) -> Result<Policy> {
    let policy: Policy = serde_json::from_str(json).context("invalid policy")?;
    policy.validate().context("invalid policy")?;
    Ok(policy)
}

/// Accept `policy` as the desired state of this host and hand it to the patch manager.
///
/// It returns as soon as the policy is handed over. The patch manager reconciles afterwards,
/// on the VP thread, so success here does not mean that anything is running.
pub fn apply(policy: Policy) -> Result<()> {
    log::info!(
        "policy revision {}: accepted, {} package(s)",
        policy.revision,
        policy.packages.len()
    );
    for (package, patches) in &policy.packages {
        for (patch, selection) in patches {
            log::info!(
                "policy revision {}: {package}/{patch} mode={} variant={}",
                policy.revision,
                selection.mode.name(),
                // The agent selects the variant when the policy does not name one.
                selection.variant.as_deref().unwrap_or("agent"),
            );
        }
    }
    ACCEPTED.send_replace(Some(policy));
    Ok(())
}
