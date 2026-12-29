//! The patch manager: the single owner of everything below the policy.
//!
//! ```text
//! PatchManager
//! ├── policy                 the current policy
//! └── packages
//!     └── Package
//!         ├── patches        what the package offers
//!         └── assignments    the patches the policy selected
//!             └── active / candidate instance
//! ```
//!
//! `set_policy` makes a policy the current one and brings the assignments in line with it.
//! `check` runs on every policy change and on every periodic tick:
//!
//! 1. follow up: ask the workers what is loaded, and finish or fail the switches under way;
//! 2. reconcile: read each package again, resolve each assignment's variant and start a
//!    switch where the wanted instance is not the active one;
//! 3. follow up again, so a switch that completes at once is finished in the same check;
//! 4. retire: remove the instances that are no longer wanted.

use crate::assignment::{Assignment, Instance, Phase, Reason};
use crate::package::{self, Package};
use crate::patch::{Variant, WorkerKind};
use crate::policy::{Mode, Policy};
use crate::worker::{InstanceStatus, Worker};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Default)]
pub struct PatchManager {
    /// The current policy. None until one is set.
    pub policy: Option<Policy>,
    /// The packages the policy names, by package ID.
    pub packages: BTreeMap<String, Package>,
    /// Instances to remove from their worker: replaced, withdrawn or failed.
    /// A removal that fails is tried again on the next check.
    pub retiring: Vec<Instance>,
    /// `<storage>/vp`: one directory per package.
    vp_dir: PathBuf,
    workers: Vec<Box<dyn Worker>>,
}

/// What resolving an assignment's variant gives.
enum Wanted {
    /// The instance to run, and the content of its file.
    Instance(Instance, Vec<u8>),
    /// No variant fits this host.
    NotApplicable,
    /// Something needed to decide is missing.
    Unresolved(String),
}

enum Fit {
    Yes,
    No,
    Unknown(String),
}

/// What the workers hold, by kind. An error means the worker could not answer.
type Loaded = Vec<(WorkerKind, Result<BTreeMap<String, InstanceStatus>, String>)>;

impl PatchManager {
    pub fn new(vp_dir: PathBuf) -> Self {
        Self {
            vp_dir,
            ..Self::default()
        }
    }

    /// Make a worker available. It replaces a worker of the same kind.
    pub fn register(&mut self, worker: Box<dyn Worker>) {
        self.workers.retain(|w| w.kind() != worker.kind());
        self.workers.push(worker);
    }

    /// Make `policy` the current policy, then reconcile.
    pub async fn set_policy(&mut self, policy: Policy) {
        log::info!(
            "policy revision {} is the current policy",
            policy.revision
        );
        self.align(&policy);
        self.policy = Some(policy);
        self.check().await;
    }

    /// One pass over every assignment. See the module documentation.
    pub async fn check(&mut self) {
        let failed = self.follow_up().await;
        self.reconcile(&failed).await;
        self.follow_up().await;
        self.retire().await;
        // A package stays only while one of its patches is assigned.
        self.packages
            .retain(|_, package| !package.assignments.is_empty());
    }

    /// Create, update and drop assignments so that there is exactly one per patch in `policy`.
    fn align(&mut self, policy: &Policy) {
        let Self {
            packages, retiring, ..
        } = self;
        for (id, patches) in &policy.packages {
            let package = packages
                .entry(id.clone())
                .or_insert_with(|| Package::unread(id));
            for (patch, selection) in patches {
                match package.assignments.get_mut(patch) {
                    Some(assignment) => assignment.requested = selection.clone(),
                    None => {
                        log::info!("{id}/{patch}: assigned");
                        package.assignments.insert(
                            patch.clone(),
                            Assignment {
                                patch: patch.clone(),
                                requested: selection.clone(),
                                active: None,
                                candidate: None,
                                reason: Reason::Install,
                                // Until the first evaluation, nothing is known.
                                phase: Phase::Unresolved,
                                error: None,
                            },
                        );
                    }
                }
            }
        }
        for (id, package) in packages.iter_mut() {
            let wanted = policy.packages.get(id);
            package.assignments.retain(|patch, assignment| {
                if wanted.is_some_and(|patches| patches.contains_key(patch)) {
                    return true;
                }
                log::info!("{id}/{patch}: no longer in the policy, assignment dropped");
                retiring.extend(assignment.active.take());
                retiring.extend(assignment.candidate.take());
                false
            });
        }
    }

    /// Ask the workers what is loaded, then finish or fail the switches under way.
    /// Returns the assignments whose switch failed in this pass, as (package, patch).
    async fn follow_up(&mut self) -> BTreeSet<(String, String)> {
        let mut loaded: Loaded = Vec::new();
        for worker in &mut self.workers {
            let instances = worker.instances().await.map_err(|err| format!("{err:#}"));
            if let Err(err) = &instances {
                log::warn!("worker {}: cannot list instances: {err}", worker.kind().name());
            }
            loaded.push((worker.kind(), instances));
        }
        let mut failed = BTreeSet::new();
        let Self {
            packages, retiring, ..
        } = self;
        for (id, package) in packages.iter_mut() {
            for (patch, assignment) in package.assignments.iter_mut() {
                let before = assignment.clone();
                // An active instance that is gone or broken no longer protects: install again.
                if let Some(active) = &assignment.active {
                    match status(&loaded, active) {
                        Some(None) => {
                            log::warn!("{id}/{patch}: active instance {} is no longer loaded", active.name);
                            assignment.active = None;
                        }
                        Some(Some(InstanceStatus::Error(err))) => {
                            log::warn!("{id}/{patch}: active instance {} failed: {err}", active.name);
                            retiring.extend(assignment.active.take());
                        }
                        _ => {}
                    }
                }
                if let Some(candidate) = &assignment.candidate {
                    match status(&loaded, candidate) {
                        // The worker cannot answer, or the candidate is still loading.
                        None | Some(Some(InstanceStatus::Loading)) => {}
                        Some(Some(InstanceStatus::Enabled)) => {
                            retiring.extend(assignment.active.take());
                            assignment.active = assignment.candidate.take();
                            assignment.phase = Phase::Stable;
                            assignment.error = None;
                        }
                        Some(Some(InstanceStatus::Error(err))) => {
                            assignment.error = Some(err.clone());
                            assignment.phase = Phase::SwitchFailed;
                            retiring.extend(assignment.candidate.take());
                            failed.insert((id.clone(), patch.clone()));
                        }
                        Some(None) => {
                            // Keep the reason a failed load gave, if there is one.
                            assignment
                                .error
                                .get_or_insert_with(|| "the candidate instance is not loaded".into());
                            assignment.phase = Phase::SwitchFailed;
                            assignment.candidate = None;
                            failed.insert((id.clone(), patch.clone()));
                        }
                    }
                }
                log_change(id, &before, assignment);
            }
        }
        failed
    }

    /// Read each package again, resolve each assignment and start the switches that are needed.
    /// An assignment in `skip` failed in this check and is tried again on the next one.
    async fn reconcile(&mut self, skip: &BTreeSet<(String, String)>) {
        let Self {
            packages,
            retiring,
            vp_dir,
            workers,
            ..
        } = self;
        for (id, package) in packages.iter_mut() {
            // A new package version shows up here. The assignments stay with the package.
            let unreadable = match package::load(vp_dir, id) {
                Ok(mut fresh) => {
                    fresh.assignments = std::mem::take(&mut package.assignments);
                    *package = fresh;
                    None
                }
                Err(err) => Some(format!("{err:#}")),
            };
            let patches: Vec<String> = package.assignments.keys().cloned().collect();
            for patch in patches {
                if skip.contains(&(id.clone(), patch.clone())) {
                    continue;
                }
                let wanted = match &unreadable {
                    Some(err) => Wanted::Unresolved(format!("the package cannot be read: {err}")),
                    None => resolve(vp_dir, package, &package.assignments[&patch], workers).await,
                };
                let assignment = package
                    .assignments
                    .get_mut(&patch)
                    .expect("assignment listed above");
                let before = assignment.clone();
                step(assignment, wanted, workers, retiring).await;
                log_change(id, &before, assignment);
            }
        }
    }

    /// Remove the instances that are no longer wanted. Failures stay for the next check.
    async fn retire(&mut self) {
        let mut remaining = Vec::new();
        for instance in std::mem::take(&mut self.retiring) {
            // The same instance can be wanted again before it was removed.
            let in_use = self
                .packages
                .values()
                .flat_map(|package| package.assignments.values())
                .flat_map(|a| a.active.iter().chain(a.candidate.iter()))
                .any(|used| used.name == instance.name);
            if in_use {
                continue;
            }
            let Some(worker) = self.workers.iter_mut().find(|w| w.kind() == instance.worker)
            else {
                remaining.push(instance);
                continue;
            };
            match worker.remove(&instance.name).await {
                Ok(()) => log::info!("removed instance {}", instance.name),
                Err(err) => {
                    log::warn!("cannot remove instance {}: {err:#}", instance.name);
                    remaining.push(instance);
                }
            }
        }
        self.retiring = remaining;
    }
}

/// What a worker reports for `instance`. None: the worker is missing or could not answer.
/// Some(None): the worker answered and does not hold it.
fn status<'a>(loaded: &'a Loaded, instance: &Instance) -> Option<Option<&'a InstanceStatus>> {
    let (_, instances) = loaded.iter().find(|(kind, _)| *kind == instance.worker)?;
    Some(instances.as_ref().ok()?.get(&instance.name))
}

/// Whether `variant` fits this host: its worker is available and its `when` holds.
async fn fits(variant: &Variant, workers: &mut [Box<dyn Worker>]) -> Fit {
    let Some(worker) = workers.iter_mut().find(|w| w.kind() == variant.worker) else {
        return match variant.worker {
            // Reserved: there is no eBPF worker, so this is a definite no.
            WorkerKind::Ebpf => Fit::No,
            // Not connected is missing information, not a no.
            kind => Fit::Unknown(format!("the {} worker is not available", kind.name())),
        };
    };
    let Some(when) = &variant.when else {
        return Fit::Yes;
    };
    match worker.holds(when).await {
        Ok(true) => Fit::Yes,
        Ok(false) => Fit::No,
        Err(err) => Fit::Unknown(format!("variant {}: {err:#}", variant.name)),
    }
}

/// Resolve the variant of an assignment and, with the mode, the instance to run.
async fn resolve(
    vp_dir: &Path,
    package: &Package,
    assignment: &Assignment,
    workers: &mut [Box<dyn Worker>],
) -> Wanted {
    let Some(patch) = package.patches.iter().find(|p| p.name == assignment.patch) else {
        return Wanted::Unresolved(format!(
            "package {} version {} does not define patch {}",
            package.id, package.version, assignment.patch
        ));
    };
    let mut selected = None;
    match &assignment.requested.variant {
        // The policy names the variant. It must still fit, and there is no fallback.
        Some(name) => {
            let Some(variant) = patch.variants.iter().find(|v| &v.name == name) else {
                return Wanted::Unresolved(format!(
                    "patch {} does not define variant {name}",
                    patch.name
                ));
            };
            match fits(variant, workers).await {
                Fit::Yes => selected = Some(variant),
                Fit::No => {}
                Fit::Unknown(err) => return Wanted::Unresolved(err),
            }
        }
        // The agent takes the first variant that fits. A variant it cannot decide on stops
        // the search: a later one must not be preferred by accident.
        None => {
            for variant in &patch.variants {
                match fits(variant, workers).await {
                    Fit::Yes => {
                        selected = Some(variant);
                        break;
                    }
                    Fit::No => {}
                    Fit::Unknown(err) => return Wanted::Unresolved(err),
                }
            }
        }
    }
    let Some(variant) = selected else {
        return Wanted::NotApplicable;
    };
    let mode = assignment.requested.mode;
    let Some(artifact) = patch.artifact(variant, mode) else {
        return Wanted::Unresolved(format!(
            "variant {} has no {} file",
            variant.name,
            mode.name()
        ));
    };
    let content = match package.read_artifact(vp_dir, artifact) {
        Ok(content) => content,
        Err(err) => return Wanted::Unresolved(format!("{err:#}")),
    };
    let instance = Instance {
        name: instance_name(&package.id, &patch.name, &package.version, mode, &content),
        worker: variant.worker,
        package_version: package.version.clone(),
        variant: variant.name.clone(),
        mode,
        artifact: artifact.to_owned(),
    };
    Wanted::Instance(instance, content)
}

/// Move one assignment to its next phase, given what is wanted.
async fn step(
    assignment: &mut Assignment,
    wanted: Wanted,
    workers: &mut [Box<dyn Worker>],
    retiring: &mut Vec<Instance>,
) {
    match wanted {
        // Missing information removes nothing.
        Wanted::Unresolved(err) => {
            assignment.phase = Phase::Unresolved;
            assignment.error = Some(err);
        }
        Wanted::NotApplicable => {
            retiring.extend(assignment.active.take());
            retiring.extend(assignment.candidate.take());
            assignment.phase = Phase::NotApplicable;
            assignment.error = None;
        }
        Wanted::Instance(wanted, content) => {
            if assignment
                .active
                .as_ref()
                .is_some_and(|active| active.name == wanted.name)
            {
                // Already in effect. The variant may differ while the file is the same.
                retiring.extend(assignment.candidate.take());
                assignment.active = Some(wanted);
                assignment.phase = Phase::Stable;
                assignment.error = None;
            } else if assignment
                .candidate
                .as_ref()
                .is_some_and(|candidate| candidate.name == wanted.name)
            {
                // Already loading. The follow-up decides how it ends.
                if assignment.phase != Phase::SwitchFailed {
                    assignment.phase = Phase::Switching;
                    assignment.error = None;
                }
            } else {
                retiring.extend(assignment.candidate.take());
                assignment.reason = reason(assignment.active.as_ref(), &wanted);
                // An instance waiting to be removed is still loaded: take it back.
                let loaded = match retiring.iter().position(|i| i.name == wanted.name) {
                    Some(index) => {
                        retiring.remove(index);
                        Ok(())
                    }
                    None => load(workers, &wanted, &content).await,
                };
                match loaded {
                    Ok(()) => {
                        assignment.phase = Phase::Switching;
                        assignment.error = None;
                    }
                    // The load may still have taken effect. The follow-up finds out.
                    Err(err) => {
                        assignment.phase = Phase::SwitchFailed;
                        assignment.error = Some(err);
                    }
                }
                assignment.candidate = Some(wanted);
            }
        }
    }
}

async fn load(
    workers: &mut [Box<dyn Worker>],
    instance: &Instance,
    content: &[u8],
) -> Result<(), String> {
    let Some(worker) = workers.iter_mut().find(|w| w.kind() == instance.worker) else {
        return Err(format!(
            "the {} worker is not available",
            instance.worker.name()
        ));
    };
    worker
        .load(&instance.name, content)
        .await
        .map_err(|err| format!("{err:#}"))
}

fn reason(active: Option<&Instance>, wanted: &Instance) -> Reason {
    match active.map(|active| (active.mode, wanted.mode)) {
        None => Reason::Install,
        Some((Mode::Monitor, Mode::Enforce)) => Reason::Promote,
        Some((Mode::Enforce, Mode::Monitor)) => Reason::Rollback,
        Some(_) => Reason::Reselect,
    }
}

/// The name of an instance in its worker. It changes with the patch, the package version,
/// the mode and the content of the file, and with nothing else. The variant is not part of
/// it, so two variants that load the same file in the same mode are the same instance.
pub fn instance_name(package: &str, patch: &str, version: &str, mode: Mode, file: &[u8]) -> String {
    let mut hash = Sha256::new();
    for field in [
        package.as_bytes(),
        patch.as_bytes(),
        version.as_bytes(),
        mode.name().as_bytes(),
        file,
    ] {
        // Length first, so that fields cannot run into each other.
        hash.update((field.len() as u64).to_be_bytes());
        hash.update(field);
    }
    let digest: String = hash.finalize()[..6]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("vp-{}-{patch}-{digest}", package.to_ascii_lowercase())
}

fn log_change(package: &str, before: &Assignment, after: &Assignment) {
    if before == after {
        return;
    }
    let name = |instance: &Option<Instance>| {
        instance
            .as_ref()
            .map_or("none".to_owned(), |i| format!("{} (variant {})", i.name, i.variant))
    };
    log::info!(
        "{package}/{}: {}, reason {}, mode {}, active {}, candidate {}{}",
        after.patch,
        after.phase.name(),
        after.reason.name(),
        after.requested.mode.name(),
        name(&after.active),
        name(&after.candidate),
        after
            .error
            .as_ref()
            .map_or(String::new(), |err| format!(", error: {err}")),
    );
}
