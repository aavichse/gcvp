//! A patch: one complete mitigation of a CVE, and the variants that implement it.
//!
//! Variant selection needs the workers, so it lives in the patch manager.

use crate::policy::Mode;
use serde::de::Error;
use serde::{Deserialize, Deserializer};
use std::collections::BTreeMap;

/// One complete mitigation. It loads a single tracing policy.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Patch {
    /// Unique within the package. The patch ID is `<package>/<name>`.
    pub name: String,
    pub summary: String,
    /// What stops working on the host while the patch enforces.
    #[serde(default)]
    pub impact: Option<String>,
    #[serde(default)]
    pub artifacts: PatchArtifacts,
    /// Implementations of this patch, in the author's order of preference.
    pub variants: Vec<Variant>,
}

impl Patch {
    /// The file `variant` loads in `mode`, as a path inside the package. The monitor file is
    /// the variant's own, or the patch's default.
    pub fn artifact<'a>(&'a self, variant: &'a Variant, mode: Mode) -> Option<&'a str> {
        match mode {
            Mode::Enforce => Some(&variant.artifacts.enforce),
            Mode::Monitor => variant
                .artifacts
                .monitor
                .as_deref()
                .or(self.artifacts.monitor.as_deref()),
        }
    }
}

/// Files shared by every variant of a patch.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchArtifacts {
    /// The monitor file of every variant that does not set its own.
    #[serde(default)]
    pub monitor: Option<String>,
}

/// One implementation of a patch for a class of hosts.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Variant {
    /// Unique within the patch.
    pub name: String,
    pub worker: WorkerKind,
    /// Facts that must hold. A variant without it fits whenever its worker is available.
    #[serde(default)]
    pub when: Option<When>,
    pub artifacts: VariantArtifacts,
    /// Settings that only the variant's worker understands. Null when there are none.
    #[serde(default)]
    pub options: serde_json::Value,
}

/// What loads a variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WorkerKind {
    Tetragon,
    /// Reserved. Not implemented.
    Ebpf,
}

impl WorkerKind {
    pub fn name(self) -> &'static str {
        match self {
            WorkerKind::Tetragon => "tetragon",
            WorkerKind::Ebpf => "ebpf",
        }
    }
}

/// The facts a variant requires, by name, with the value each must have. Every one must hold.
/// A host fact's name starts with `host.`, as in `host.kernel`, and the agent answers it
/// (see `host`). A worker fact's name starts with the variant's own worker, as in
/// `tetragon.uprobe_regs_change`, and that worker answers it.
pub type When = BTreeMap<String, FactValue>;

/// The value a fact must have.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum FactValue {
    Bool(bool),
    Number(i64),
    Text(String),
    /// Alternatives: the fact holds when any entry does. Never empty, and never a list of lists.
    AnyOf(#[serde(deserialize_with = "alternatives")] Vec<FactValue>),
}

impl FactValue {
    /// The values the fact may have: the entries of a list, or the one value.
    pub fn alternatives(&self) -> &[FactValue] {
        match self {
            FactValue::AnyOf(entries) => entries,
            one => std::slice::from_ref(one),
        }
    }
}

fn alternatives<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<FactValue>, D::Error> {
    let entries = Vec::<FactValue>::deserialize(deserializer)?;
    if entries.is_empty() {
        return Err(D::Error::custom("an empty list of values"));
    }
    if entries.iter().any(|entry| matches!(entry, FactValue::AnyOf(_))) {
        return Err(D::Error::custom("a list inside a list of values"));
    }
    Ok(entries)
}

/// The files of one variant, as paths inside the package.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VariantArtifacts {
    /// The file loaded in enforce mode.
    pub enforce: String,
    /// Replaces the patch's default monitor file for this variant.
    #[serde(default)]
    pub monitor: Option<String>,
}
