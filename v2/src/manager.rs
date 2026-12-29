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
//! 1. health: ask every worker for its health. An unreachable worker is not called again in
//!    this check;
//! 2. report: read the counters of the loaded instances;
//! 3. follow up: ask the workers what is loaded, and finish or fail the switches under way;
//! 4. reconcile: read the host and each package again, resolve each assignment's variant and
//!    start a switch where the wanted instance is not the active one. The patch manager
//!    answers a variant's host facts itself and asks the worker only for its own. A variant
//!    of an unreachable worker cannot be resolved;
//! 5. follow up again, so a switch that completes at once is finished in the same check;
//! 6. retire: remove the instances that are no longer wanted.
//!
//! Incidents do not wait for a check. Every worker sends them to one channel, and `file`
//! completes each one as it arrives: it finds the patch from the instance name, adds the
//! snapshot, the run and the sequence, and keeps it in the patch's report and in the ring.

use crate::assignment::{Assignment, Instance, Phase, Reason};
use crate::host::{self, Host};
use crate::package::{self, Package};
use crate::patch::{Variant, When, WorkerKind};
use crate::policy::{Mode, Policy};
use crate::report::{PatchReport, Ring};
use crate::worker::{
    Health, Incident, IncidentReceiver, IncidentSender, InstanceState, InstanceStatus, Worker,
    WorkerHealth, INCIDENT_CHANNEL,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::mem::discriminant;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, watch};

pub struct PatchManager {
    /// The current policy. None until one is set.
    pub policy: Option<Policy>,
    /// The packages the policy names, by package ID.
    pub packages: BTreeMap<String, Package>,
    /// Instances to remove from their worker: replaced, withdrawn or failed.
    /// A removal that fails is tried again on the next check.
    pub retiring: Vec<Instance>,
    /// What the instances of each patch in the policy did, by patch ID.
    pub reports: BTreeMap<String, PatchReport>,
    /// The most recent incidents of all patches, in sequence order.
    pub ring: Ring,
    /// This run of the agent: its start time, in milliseconds since the Unix epoch. It tells
    /// a consumer of the ring that the sequence started again.
    pub run: u64,
    /// The sending end of the incident channel. Each worker gets one of its own from it.
    incident_channel: mpsc::Sender<(WorkerKind, Incident)>,
    /// The reading end, until `take_incidents` gives it away.
    incidents: Option<IncidentReceiver>,
    /// The sender each worker was given, for the count of what it dropped.
    senders: BTreeMap<WorkerKind, IncidentSender>,
    /// The sequence of the last incident filed, for whoever waits for the next one.
    filed: watch::Sender<u64>,
    /// `<storage>/vp`: one directory per package.
    vp_dir: PathBuf,
    workers: Vec<Box<dyn Worker>>,
    /// What the last check learned about each worker's health.
    health: BTreeMap<WorkerKind, HealthRecord>,
    /// Reads the host the agent runs on. Tests replace it.
    read_host: Box<dyn Fn() -> anyhow::Result<Host> + Send>,
    /// What the last check read about the host, or why it could not. None before the first.
    host: Option<Result<Host, String>>,
}

/// What the patch manager last learned about a worker's health.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthRecord {
    pub health: Health,
    /// What the worker says about itself.
    pub description: String,
    /// When it entered this health.
    pub since: SystemTime,
    /// When it was last asked.
    pub checked: SystemTime,
    /// How many instances it holds for the agent. None while it cannot say.
    pub instances: Option<usize>,
}

/// What resolving an assignment's variant gives.
enum Wanted {
    /// The instance to run.
    Instance(Instance),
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
type Loaded = Vec<(WorkerKind, Result<BTreeMap<String, InstanceState>, String>)>;

impl Default for PatchManager {
    fn default() -> Self {
        Self::new(PathBuf::new())
    }
}

impl PatchManager {
    pub fn new(vp_dir: PathBuf) -> Self {
        let (incident_channel, incidents) = mpsc::channel(INCIDENT_CHANNEL);
        let run = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since_epoch| since_epoch.as_millis() as u64);
        Self {
            policy: None,
            packages: BTreeMap::new(),
            retiring: Vec::new(),
            reports: BTreeMap::new(),
            ring: Ring::default(),
            run,
            incident_channel,
            incidents: Some(incidents),
            senders: BTreeMap::new(),
            filed: watch::Sender::new(0),
            vp_dir,
            workers: Vec::new(),
            health: BTreeMap::new(),
            read_host: Box::new(Host::read),
            host: None,
        }
    }

    /// Read the host with `read` from now on, in place of the machine the agent runs on.
    pub fn read_host_with(&mut self, read: impl Fn() -> anyhow::Result<Host> + Send + 'static) {
        self.read_host = Box::new(read);
    }

    /// What the last check read about the host, or why it could not. None before the first.
    pub fn host(&self) -> Option<&Result<Host, String>> {
        self.host.as_ref()
    }

    /// Read the host again: a distribution can be upgraded while the agent runs. A change
    /// is logged once, when it happens.
    fn observe_host(&mut self) {
        let host = (self.read_host)().map_err(|err| format!("{err:#}"));
        if self.host.as_ref() != Some(&host) {
            match &host {
                Ok(host) => log::info!(
                    "host: kernel {}, {}, distro {}, version {}",
                    host.kernel,
                    host.arch,
                    host.distro.join(" "),
                    host.distro_version.as_deref().unwrap_or("none")
                ),
                Err(err) => log::warn!("the host facts cannot be read: {err}"),
            }
        }
        self.host = Some(host);
    }

    /// Make a worker available, and give it the channel it sends its incidents to.
    /// It replaces a worker of the same kind.
    pub fn register(&mut self, mut worker: Box<dyn Worker>) {
        let kind = worker.kind();
        let sender = IncidentSender::new(kind, self.incident_channel.clone());
        worker.attach(sender.clone());
        self.senders.insert(kind, sender);
        self.workers.retain(|w| w.kind() != kind);
        self.workers.push(worker);
    }

    /// The reading end of the incident channel, for the caller that will hand each incident
    /// to `file` as it arrives. None when it was already taken.
    pub fn take_incidents(&mut self) -> Option<IncidentReceiver> {
        self.incidents.take()
    }

    /// File the incidents that wait on the channel, when nobody took its reading end.
    pub fn file_waiting(&mut self) {
        let Some(mut incidents) = self.incidents.take() else {
            return;
        };
        while let Ok((kind, incident)) = incidents.try_recv() {
            self.file(kind, incident);
        }
        self.incidents = Some(incidents);
    }

    /// How many incidents of the worker of this kind found the incident channel full.
    pub fn incidents_dropped(&self, kind: WorkerKind) -> u64 {
        self.senders.get(&kind).map_or(0, IncidentSender::dropped)
    }

    /// The sequence of the last incident filed, to wait for the next one.
    pub fn filed(&self) -> watch::Receiver<u64> {
        self.filed.subscribe()
    }

    /// Complete one incident of the worker of kind `kind` and keep it: in the report of its
    /// patch and in the ring. The patch is found from the instance name: in the instance
    /// records, then among the instances the patch manager holds, whose record the incident
    /// then starts. An incident of an unknown instance is dropped and gets no sequence.
    pub fn file(&mut self, kind: WorkerKind, incident: Incident) {
        let Self {
            packages,
            retiring,
            reports,
            ..
        } = self;
        let name = &incident.instance;
        let known = reports
            .iter()
            .find(|(_, report)| report.knows(name))
            .map(|(patch, _)| patch.clone());
        let patch = known.or_else(|| {
            let held = packages
                .values()
                .flat_map(|package| package.assignments.values())
                .flat_map(|a| a.active.iter().chain(a.candidate.iter()))
                .chain(retiring.iter())
                .find(|held| held.name == *name && held.worker == kind)?;
            let report = reports.entry(held.patch.clone()).or_default();
            report.start(held, SystemTime::now());
            Some(held.patch.clone())
        });
        let sequence = self.ring.latest() + 1;
        let filed = patch.and_then(|patch| {
            self.reports
                .get_mut(&patch)?
                .file(&patch, kind, self.run, sequence, incident)
        });
        match filed {
            Some(filed) => {
                self.ring.push(filed);
                self.filed.send_replace(sequence);
            }
            None => log::debug!(
                "dropped an incident of an instance the {} worker does not hold for a patch in the policy",
                kind.name()
            ),
        }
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

    /// The health of every registered worker, as of the last check. None before the first.
    pub fn worker_health(&self) -> Vec<(WorkerKind, Option<&HealthRecord>)> {
        self.workers
            .iter()
            .map(|worker| (worker.kind(), self.health.get(&worker.kind())))
            .collect()
    }

    /// One pass over every assignment. See the module documentation.
    pub async fn check(&mut self) {
        self.file_waiting();
        let loaded = self.observe(true).await;
        self.record(&loaded);
        let failed = self.follow_up(&loaded);
        self.reconcile(&failed).await;
        // A switch that completes at once is finished in the same check.
        let loaded = self.observe(false).await;
        self.record(&loaded);
        self.follow_up(&loaded);
        self.retire().await;
        // A package stays only while one of its patches is assigned.
        self.packages
            .retain(|_, package| !package.assignments.is_empty());
        // A report stays only while its patch is in the policy.
        let packages = &self.packages;
        self.reports.retain(|patch, _| {
            patch.split_once('/').is_some_and(|(id, patch)| {
                packages
                    .get(id)
                    .is_some_and(|package| package.assignments.contains_key(patch))
            })
        });
    }

    /// Read the counters of every instance the patch manager knows, given what the workers
    /// hold. A record starts when its instance is first seen in effect, and ends when its
    /// worker no longer holds it. A worker that could not answer changes nothing.
    fn record(&mut self, loaded: &Loaded) {
        let Self {
            packages,
            retiring,
            reports,
            ..
        } = self;
        let now = SystemTime::now();
        let assigned = packages
            .values()
            .flat_map(|package| package.assignments.values())
            .flat_map(|a| a.active.iter().chain(a.candidate.iter()));
        for instance in assigned.chain(retiring.iter()) {
            let Some(state) = state(loaded, instance) else {
                continue;
            };
            let report = reports.entry(instance.patch.clone()).or_default();
            match state {
                Some(state) => report.observe(instance, state, now),
                None => report.close(&instance.name, now),
            }
        }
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

    /// Ask every worker what it holds. With `ask_health`, ask its health first and record it:
    /// that is the health of this check. An unreachable worker is not asked what it holds.
    async fn observe(&mut self, ask_health: bool) -> Loaded {
        let Self {
            workers, health, ..
        } = self;
        let now = SystemTime::now();
        let mut loaded: Loaded = Vec::new();
        for worker in workers.iter_mut() {
            let kind = worker.kind();
            // The health of this check: asked now, or as recorded when the check started.
            let reported = match ask_health {
                true => Some(worker.health().await),
                false => None,
            };
            let unreachable = match &reported {
                Some(reported) => unreachable_reason(&reported.health),
                None => health
                    .get(&kind)
                    .and_then(|record| unreachable_reason(&record.health)),
            }
            .map(str::to_owned);
            let instances = match unreachable {
                Some(reason) => Err(reason),
                None => worker.instances().await.map_err(|err| format!("{err:#}")),
            };
            if let Some(mut reported) = reported {
                // A worker that says it is fine but cannot say what it holds cannot be used.
                if let Err(err) = &instances {
                    if unreachable_reason(&reported.health).is_none() {
                        reported.health = Health::Unreachable(err.clone());
                    }
                }
                let count = instances.as_ref().ok().map(BTreeMap::len);
                record_health(health, kind, reported, count, now);
            } else if let (Ok(held), Some(record)) = (&instances, health.get_mut(&kind)) {
                // The count is from the last listing of the check.
                record.instances = Some(held.len());
            }
            loaded.push((kind, instances));
        }
        loaded
    }

    /// Finish or fail the switches under way, given what the workers hold.
    /// Returns the assignments whose switch failed in this pass, as (package, patch).
    fn follow_up(&mut self, loaded: &Loaded) -> BTreeSet<(String, String)> {
        let mut failed = BTreeSet::new();
        let Self {
            packages, retiring, ..
        } = self;
        for (id, package) in packages.iter_mut() {
            for (patch, assignment) in package.assignments.iter_mut() {
                let before = assignment.clone();
                // An active instance that is gone or broken no longer protects: install again.
                if let Some(active) = &assignment.active {
                    match status(loaded, active) {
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
                    match status(loaded, candidate) {
                        // The worker cannot answer, or the candidate is still loading.
                        None | Some(Some(InstanceStatus::Loading)) => {}
                        // In effect: enabled, or armed with no target yet.
                        Some(Some(InstanceStatus::Enabled | InstanceStatus::Armed)) => {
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
        self.observe_host();
        let Self {
            packages,
            retiring,
            vp_dir,
            workers,
            health,
            host,
            ..
        } = self;
        let unread = Err("they were not read yet".to_owned());
        let host = host.as_ref().unwrap_or(&unread);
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
                    None => {
                        let assignment = &package.assignments[&patch];
                        resolve(vp_dir, package, assignment, host, workers, health).await
                    }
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
            // An unreachable worker is not called: the removal waits for the next check.
            let reachable = !self
                .health
                .get(&instance.worker)
                .is_some_and(|record| unreachable_reason(&record.health).is_some());
            let worker = self.workers.iter_mut().find(|w| w.kind() == instance.worker);
            let (Some(worker), true) = (worker, reachable) else {
                remaining.push(instance);
                continue;
            };
            match worker.remove(&instance.name).await {
                Ok(()) => {
                    log::info!("removed instance {}", instance.name);
                    if let Some(report) = self.reports.get_mut(&instance.patch) {
                        report.close(&instance.name, SystemTime::now());
                    }
                }
                Err(err) => {
                    log::warn!("cannot remove instance {}: {err:#}", instance.name);
                    remaining.push(instance);
                }
            }
        }
        self.retiring = remaining;
    }
}

/// Why a worker cannot be used, when its health is Unreachable.
fn unreachable_reason(health: &Health) -> Option<&str> {
    match health {
        Health::Unreachable(reason) => Some(reason),
        _ => None,
    }
}

/// Keep what a worker reported. A change of health is logged once, when it happens, and
/// "since" moves only when the worker passes from one health to another.
fn record_health(
    records: &mut BTreeMap<WorkerKind, HealthRecord>,
    kind: WorkerKind,
    reported: WorkerHealth,
    instances: Option<usize>,
    now: SystemTime,
) {
    let WorkerHealth {
        health,
        description,
    } = reported;
    let previous = records.get(&kind);
    if previous.map(|record| &record.health) != Some(&health) {
        match &health {
            Health::Healthy => log::info!("the {} worker is healthy: {description}", kind.name()),
            Health::Degraded(reason) => {
                log::warn!("the {} worker is degraded: {reason}", kind.name())
            }
            Health::Unreachable(reason) => {
                log::warn!("the {} worker cannot be reached: {reason}", kind.name())
            }
        }
    }
    let since = match previous {
        Some(record) if discriminant(&record.health) == discriminant(&health) => record.since,
        _ => now,
    };
    records.insert(
        kind,
        HealthRecord {
            health,
            description,
            since,
            checked: now,
            instances,
        },
    );
}

/// What a worker reports for `instance`. None: the worker is missing or could not answer.
/// Some(None): the worker answered and does not hold it.
fn state<'a>(loaded: &'a Loaded, instance: &Instance) -> Option<Option<&'a InstanceState>> {
    let (_, instances) = loaded.iter().find(|(kind, _)| *kind == instance.worker)?;
    Some(instances.as_ref().ok()?.get(&instance.name))
}

/// The status a worker reports for `instance`, as `state` gives it.
fn status<'a>(loaded: &'a Loaded, instance: &Instance) -> Option<Option<&'a InstanceStatus>> {
    Some(state(loaded, instance)?.map(|state| &state.status))
}

/// Whether `variant` fits this host: its worker is available and its `when` holds.
///
/// The host facts are asked first, and of `host`, not of the worker. One that does not hold
/// is a definite no, whatever the state of the worker.
async fn fits(
    variant: &Variant,
    host: &Result<Host, String>,
    workers: &mut [Box<dyn Worker>],
    health: &BTreeMap<WorkerKind, HealthRecord>,
) -> Fit {
    let worker = workers.iter_mut().find(|w| w.kind() == variant.worker);
    // Reserved: there is no eBPF worker, so this is a definite no.
    if worker.is_none() && variant.worker == WorkerKind::Ebpf {
        return Fit::No;
    }
    let (host_facts, worker_facts): (When, When) = variant
        .when
        .iter()
        .flatten()
        .map(|(fact, required)| (fact.clone(), required.clone()))
        .partition(|(fact, _)| host::is_fact(fact));
    for (fact, required) in &host_facts {
        let host = match host {
            Ok(host) => host,
            Err(err) => return Fit::Unknown(format!("the host facts cannot be read: {err}")),
        };
        match host.holds(fact, required) {
            Ok(true) => {}
            Ok(false) => return Fit::No,
            Err(err) => return Fit::Unknown(format!("variant {}: {err:#}", variant.name)),
        }
    }
    let Some(worker) = worker else {
        // Not registered is missing information, not a no.
        return Fit::Unknown(format!(
            "the {} worker is not available",
            variant.worker.name()
        ));
    };
    // A worker that cannot be reached is missing information too.
    if let Some(Health::Unreachable(reason)) = health.get(&variant.worker).map(|r| &r.health) {
        return Fit::Unknown(format!(
            "the {} worker cannot be reached: {reason}",
            variant.worker.name()
        ));
    }
    // The worker is asked only for its own facts.
    if worker_facts.is_empty() {
        return Fit::Yes;
    }
    match worker.holds(&worker_facts).await {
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
    host: &Result<Host, String>,
    workers: &mut [Box<dyn Worker>],
    health: &BTreeMap<WorkerKind, HealthRecord>,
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
            match fits(variant, host, workers, health).await {
                Fit::Yes => selected = Some(variant),
                Fit::No => {}
                Fit::Unknown(err) => return Wanted::Unresolved(err),
            }
        }
        // The agent takes the first variant that fits. A variant it cannot decide on stops
        // the search: a later one must not be preferred by accident.
        None => {
            for variant in &patch.variants {
                match fits(variant, host, workers, health).await {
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
    // The name follows the content of the file, so it is read here as well as by the worker.
    let file = match package.artifact_file(vp_dir, artifact) {
        Ok(file) => file,
        Err(err) => return Wanted::Unresolved(format!("{err:#}")),
    };
    let content = match std::fs::read(&file) {
        Ok(content) => content,
        Err(err) => return Wanted::Unresolved(format!("read {}: {err}", file.display())),
    };
    Wanted::Instance(Instance {
        name: instance_name(
            &package.id,
            &patch.name,
            &package.version,
            mode,
            &content,
            &variant.options,
        ),
        patch: format!("{}/{}", package.id, patch.name),
        package_version: package.version.clone(),
        variant: variant.name.clone(),
        mode,
        worker: variant.worker,
        file,
        options: variant.options.clone(),
    })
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
        Wanted::Instance(wanted) => {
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
                    None => load(workers, &wanted).await,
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

async fn load(workers: &mut [Box<dyn Worker>], instance: &Instance) -> Result<(), String> {
    let Some(worker) = workers.iter_mut().find(|w| w.kind() == instance.worker) else {
        return Err(format!(
            "the {} worker is not available",
            instance.worker.name()
        ));
    };
    worker
        .load(instance)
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
/// the mode, the content of the file and the options, and with nothing else. The variant is
/// not part of it, so two variants that load the same file with the same options in the same
/// mode are the same instance.
pub fn instance_name(
    package: &str,
    patch: &str,
    version: &str,
    mode: Mode,
    file: &[u8],
    options: &serde_json::Value,
) -> String {
    // serde_json writes object keys in sorted order, so equal options give equal text.
    let options = options.to_string();
    let mut hash = Sha256::new();
    for field in [
        package.as_bytes(),
        patch.as_bytes(),
        version.as_bytes(),
        mode.name().as_bytes(),
        file,
        options.as_bytes(),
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
