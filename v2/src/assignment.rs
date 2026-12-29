//! An assignment: a patch as the policy asked for it on this host.
//!
//! One per selected patch, held by its package. It names the instance in effect, the instance
//! replacing it and how far the switch got. A patch that is not in the policy has no assignment.
//!
//! The patch manager moves an assignment from phase to phase.

use crate::patch::WorkerKind;
use crate::policy::{Mode, PatchSelection};
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assignment {
    /// The patch it represents: its name within the package.
    pub patch: String,
    /// What the policy asks for this patch: the mode and, optionally, the variant.
    pub requested: PatchSelection,
    /// The instance in effect: the last one Tetragon reported enabled.
    pub active: Option<Instance>,
    /// The instance replacing it, not yet enabled.
    pub candidate: Option<Instance>,
    /// Why the current or last switch started.
    pub reason: Reason,
    pub phase: Phase,
    /// Why the variant could not be resolved or the candidate failed.
    pub error: Option<String>,
}

/// Where an assignment stands. In every phase but `NotApplicable`, the active instance,
/// if there is one, stays in effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// A candidate is loading. The active instance stays until the candidate is enabled.
    Switching,
    /// The active instance is the wanted one. There is no candidate.
    Stable,
    /// No variant fits this host. Nothing is loaded.
    NotApplicable,
    /// The candidate was rejected or did not become enabled. Retried on the next check.
    SwitchFailed,
    /// A fact could not be read, so the variant cannot be resolved. Nothing is removed.
    Unresolved,
}

impl Phase {
    pub fn name(self) -> &'static str {
        match self {
            Phase::Switching => "Switching",
            Phase::Stable => "Stable",
            Phase::NotApplicable => "NotApplicable",
            Phase::SwitchFailed => "SwitchFailed",
            Phase::Unresolved => "Unresolved",
        }
    }
}

/// Why a switch starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// There is no active instance yet.
    Install,
    /// The requested mode went from monitor to enforce.
    Promote,
    /// The requested mode went from enforce to monitor.
    Rollback,
    /// Same mode, another file: a new package version or another variant.
    Reselect,
}

impl Reason {
    pub fn name(self) -> &'static str {
        match self {
            Reason::Install => "Install",
            Reason::Promote => "Promote",
            Reason::Rollback => "Rollback",
            Reason::Reselect => "Reselect",
        }
    }
}

/// A patch after its variant is resolved: one variant, one mode, one artifact. It is what the
/// variant's worker is given to load.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instance {
    /// Its name in the worker.
    pub name: String,
    /// The patch ID, `<package>/<patch>`.
    pub patch: String,
    /// The package version it was resolved from.
    pub package_version: String,
    pub variant: String,
    pub mode: Mode,
    /// The worker that holds it.
    pub worker: WorkerKind,
    /// The variant's file for the mode, as a path on disk.
    pub file: PathBuf,
    /// The variant's `options`. Null when there are none.
    pub options: serde_json::Value,
}
