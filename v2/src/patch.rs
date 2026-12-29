//! A patch: one complete mitigation of a CVE, and the variants that implement it.
//!
//! Variant selection needs the workers, so it lives in the patch manager.

use crate::policy::Mode;
use serde::Deserialize;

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
    /// Host facts that must hold. A variant without it fits whenever its worker is available.
    #[serde(default)]
    pub when: Option<When>,
    pub artifacts: VariantArtifacts,
}

/// What loads a variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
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

/// Host facts a variant requires. Every fact that is set must hold.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct When {
    #[serde(default, rename = "tetragon.uprobe_regs_change")]
    pub uprobe_regs_change: Option<bool>,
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
