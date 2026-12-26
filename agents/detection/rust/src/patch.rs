//! In-memory desired specs and worker observations, owned by the POC thread.
use crate::incident::{Reporter, Target, Targets};
pub use crate::package::When;
use crate::{
    package,
    policy::{Mode, VpPolicy},
};
use anyhow::{bail, Result};
use serde::Serialize;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::watch;

#[derive(Clone, Serialize)]
pub struct PatchSpec {
    pub patch_id: String,
    #[serde(skip)]
    pub fingerprint: String,
    pub package_id: String,
    pub version: String,
    pub variant: String,
    pub worker: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<Mode>,
    #[serde(skip)]
    pub artifact: Vec<u8>,
    #[cfg(feature = "native-ebpf")]
    #[serde(skip)]
    pub native: crate::ebpf::Config,
}

#[derive(Serialize)]
struct PatchInstance {
    instance_id: String,
    #[serde(flatten)]
    spec: Box<PatchSpec>,
    handle: String,
    // Only a successful add by this manager grants permission to delete.
    owned: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    removal_error: Option<String>,
    report: Option<PatchInstanceReport>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PatchInstanceStatus {
    Pending,
    /// The worker reports enforcement enabled. This does not prove CVE coverage.
    Enabled,
    Monitoring,
    Skipped,
    Disabled,
    Degraded,
    Error,
    Missing,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Observation {
    pub status: PatchInstanceStatus,
    pub worker_internal_id: Option<String>,
    pub error: Option<String>,
    pub extended_info: Map<String, Value>,
}

impl Observation {
    /// Records an unknown worker state and the error that prevented inspection.
    pub fn unknown(error: String) -> Self {
        Self {
            status: PatchInstanceStatus::Unknown,
            worker_internal_id: None,
            error: Some(error),
            extended_info: Map::new(),
        }
    }
}

#[derive(Serialize)]
struct PatchInstanceReport {
    checked_at_unix: u64,
    #[serde(flatten)]
    observation: Observation,
}

// A successful inventory is complete. Only then does an omitted handle mean missing.
pub type Inventory = HashMap<String, Observation>;

/// Shares capability results, including errors, across one assignment.
#[derive(Default)]
pub struct SelectionContext {
    pub(crate) tetragon_uprobe_regs_change: Option<Result<bool, String>>,
}

#[tonic::async_trait]
pub trait PatchHandler: Send {
    /// Returns the worker name used in package manifests and handler registration.
    fn worker(&self) -> &'static str;

    /// Evaluates a known condition. An unavailable fact is an error rather than a mismatch.
    async fn check_when(&mut self, _when: &When, _context: &mut SelectionContext) -> Result<bool> {
        bail!("worker {} does not support this condition", self.worker());
    }

    /// A handler can consume its own stream or native event buffer independently of polling.
    fn start_incidents(&self, _targets: watch::Receiver<Targets>, _reporter: Reporter) {}

    /// Derives the worker-facing handle used to apply and look up this patch.
    fn resolve_handle(&self, spec: &PatchSpec) -> String;

    /// Submits the patch artifact to the worker under the given handle.
    async fn apply(&mut self, spec: &PatchSpec, handle: &str) -> Result<()>;

    /// Remove one previously applied instance by its exact worker handle.
    async fn remove(&mut self, handle: &str) -> Result<()>;

    /// Limit active repair to selected revisions. Still inventory retiring
    /// handles so ownership can be checked before withdrawal.
    fn set_desired(&mut self, _handles: HashSet<String>) {}

    /// Translate native state into PatchInstanceStatus and keep native details in extended_info.
    /// Return a complete snapshot of worker observations keyed by handle.
    /// A missing entry in a successful snapshot means the patch is absent.
    async fn inventory(&mut self) -> Result<Inventory>;
}

impl PatchInstance {
    fn ready(&self) -> bool {
        let expected = if self.spec.mode == Some(Mode::Monitor) {
            PatchInstanceStatus::Monitoring
        } else {
            PatchInstanceStatus::Enabled
        };
        self.report
            .as_ref()
            .is_some_and(|r| r.observation.status == expected)
    }
    /// Stores the latest observation and check time, logging any change in the observation.
    /// An unknown observation keeps the last known worker ID when it has no ID of its own.
    fn observe(&mut self, mut observation: Observation, checked_at_unix: u64) {
        let previous = self.report.as_ref().map(|s| &s.observation);
        let old_id = previous.and_then(|s| s.worker_internal_id.as_ref());
        // On inspection failure preserve the last known ID, never a stale enabled state.
        if observation.status == PatchInstanceStatus::Unknown
            && observation.worker_internal_id.is_none()
        {
            observation.worker_internal_id = old_id.cloned();
        }
        if let (Some(old), Some(new)) = (old_id, &observation.worker_internal_id) {
            if old != new {
                self.owned = false;
                log::warn!(
                    "handle={} worker ID changed from {old} to {new}, ownership unverified",
                    self.handle
                );
            }
        } else if previous.is_none() && observation.worker_internal_id.is_some() {
            log::warn!(
                "handle={} already present, ownership unverified, skipping add",
                self.handle
            );
        }
        if observation.status == PatchInstanceStatus::Missing {
            self.owned = false;
        }
        let changed = previous != Some(&observation);
        let report = PatchInstanceReport {
            checked_at_unix,
            observation,
        };
        if changed {
            log::info!(
                "patch_id={} instance_id={} worker={} handle={} report={}",
                self.spec.patch_id,
                self.instance_id,
                self.spec.worker,
                self.handle,
                serde_json::json!(report)
            );
        }
        self.report = Some(report);
    }
}

#[derive(Default)]
pub struct PatchManager {
    pub(crate) incidents: Reporter,
    subscriptions: HashMap<&'static str, watch::Sender<Targets>>,
    handlers: HashMap<&'static str, Box<dyn PatchHandler>>,
    // A fingerprint identifies the exact revision to reuse on repeated assignments.
    packages: BTreeMap<String, Result<String, String>>,
    // Preserve one verified revision through failed or pending replacements,
    // including temporary inventory failures while repairing the fallback.
    verified: HashMap<String, String>,
    instances: HashMap<String, PatchInstance>,
}

impl PatchManager {
    pub(crate) fn resolution(&self, id: &str) -> &'static str {
        match self.packages.get(id) {
            Some(Ok(_)) => "resolved",
            Some(Err(_)) => "failed",
            None => "pending",
        }
    }

    #[cfg(test)]
    pub(crate) fn dump_packages(&self) -> Value {
        serde_json::json!({"packages":self.package_rows(false)})
    }

    pub(crate) fn package_rows(&self, resolved_only: bool) -> Vec<Value> {
        self.packages
            .iter()
            .filter(|(_, result)| !resolved_only || result.is_ok())
            .map(|(id, result)| match result {
                Ok(key) => {
                    let instance = &self.instances[key];
                    let mut selected = serde_json::json!(instance.spec);
                    selected["instance_id"] = Value::String(instance.instance_id.clone());
                    selected
                }
                Err(error) => serde_json::json!({"package_id": id, "error": error}),
            })
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn dump_patches(&self) -> Value {
        serde_json::json!({"patches":self.instance_rows(None)})
    }

    pub(crate) fn instance_rows(&self, worker: Option<&str>) -> Vec<Value> {
        let mut patches: Vec<_> = self
            .instances
            .values()
            .filter(|i| worker.is_none_or(|w| i.spec.worker == w))
            .collect();
        patches.sort_unstable_by_key(|instance| (&instance.spec.patch_id, &instance.instance_id));
        patches
            .into_iter()
            .map(|instance| {
                let selection = match self.packages.get(&instance.spec.package_id) {
                    Some(Ok(key)) if key == &instance.spec.fingerprint => "selected",
                    Some(Ok(_)) => "other",
                    _ if instance.removal_error.is_some() => "withdrawn",
                    _ => "unresolved",
                };
                let mut row = serde_json::json!(instance);
                row["selection"] = Value::from(selection);
                row
            })
            .collect()
    }

    /// Registers a handler by worker name, replacing any handler with the same name.
    pub fn register(&mut self, handler: impl PatchHandler + 'static) {
        let (tx, rx) = watch::channel(Targets::new());
        handler.start_incidents(rx, self.incidents.clone());
        self.subscriptions.insert(handler.worker(), tx);
        self.handlers.insert(handler.worker(), Box::new(handler));
    }

    /// Repair the selected revision and its last verified fallback.
    /// A successful inventory that omits a handle means `Missing`.
    /// An inventory error means `Unknown`.
    async fn refresh_status(&mut self) {
        for (worker, handler) in &mut self.handlers {
            // Keep the verified fallback repairing links until the selected
            // variant is healthy, even when promotion fails to load.
            let desired = self
                .instances
                .iter()
                .filter(|(_, i)| i.spec.worker == *worker)
                .filter(|(key, i)| {
                    let id = &i.spec.package_id;
                    self.packages.get(id).and_then(|r| r.as_ref().ok()) == Some(*key)
                        || self.verified.get(id) == Some(*key)
                })
                .map(|(_, i)| i.handle.clone())
                .collect();
            let mut instances = self
                .instances
                .values_mut()
                .filter(|instance| instance.spec.worker == *worker)
                .peekable();
            if instances.peek().is_none() {
                continue;
            }
            handler.set_desired(desired);
            let inventory = handler.inventory().await;
            let checked_at = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            for instance in instances {
                let observation = match &inventory {
                    Ok(entries) => {
                        entries
                            .get(&instance.handle)
                            .cloned()
                            .unwrap_or_else(|| Observation {
                                status: PatchInstanceStatus::Missing,
                                worker_internal_id: None,
                                error: None,
                                extended_info: Map::new(),
                            })
                    }
                    Err(error) => Observation::unknown(format!("{error:#}")),
                };
                instance.observe(observation, checked_at);
            }
            // Only subscribe to verified monitor variants or observed enforcement.
            let targets: Targets = self
                .instances
                .values()
                .filter(|i| {
                    i.spec.worker == *worker
                        && i.report.as_ref().is_some_and(|r| {
                            r.observation.status == PatchInstanceStatus::Enabled
                                || (*worker == "tetragon"
                                    && i.spec.mode == Some(Mode::Monitor)
                                    && r.observation.status == PatchInstanceStatus::Monitoring)
                        })
                })
                .map(|i| {
                    (
                        i.handle.clone(),
                        Target {
                            instance_id: i.instance_id.clone(),
                            patch_id: i.spec.patch_id.clone(),
                            package_id: i.spec.package_id.clone(),
                            version: i.spec.version.clone(),
                            worker: i.spec.worker.clone(),
                            monitoring: i.spec.mode == Some(Mode::Monitor) && i.ready(),
                        },
                    )
                })
                .collect();
            self.subscriptions[worker].send_if_modified(|previous| {
                if *previous == targets {
                    return false;
                }
                *previous = targets;
                true
            });
        }
        for (id, selection) in &self.packages {
            if let Ok(key) = selection {
                if self.instances[key].ready() && self.verified.get(id) != Some(key) {
                    self.verified.insert(id.clone(), key.clone());
                }
            }
        }
    }

    async fn select(
        &mut self,
        root: &Path,
        package_id: &str,
        requested: Option<Mode>,
        context: &mut SelectionContext,
    ) -> Result<PatchSpec> {
        let package = package::load(root, package_id)?;
        let mode = if package.variants.iter().any(|v| v.mode.is_some()) {
            Some(requested.unwrap_or(Mode::Monitor))
        } else if requested.is_some() {
            bail!("package does not declare mode-specific variants")
        } else {
            None
        };
        let mut supported = false;
        let mut first_error = None;
        if mode.is_some() && !package.variants.iter().any(|v| v.mode == mode) {
            bail!("package has no variant for the requested mode");
        }
        for variant in &package.variants {
            if variant.mode != mode {
                continue;
            }
            let Some(handler) = self.handlers.get_mut(variant.worker.as_str()) else {
                continue;
            };
            supported = true;
            if let Some(when) = &variant.when {
                match handler.check_when(when, context).await {
                    Ok(true) => (),
                    Ok(false) => continue,
                    Err(error) => {
                        first_error.get_or_insert_with(|| {
                            error.context(format!("variant {} condition unresolved", variant.name))
                        });
                        continue;
                    }
                }
            }
            return package::load_variant(root, &package, variant);
        }
        if let Some(error) = first_error {
            return Err(error);
        }
        if supported {
            bail!("no variant conditions matched");
        }
        if package
            .variants
            .iter()
            .any(|v| v.mode == mode && v.worker == "tetragon")
        {
            bail!("Tetragon unavailable. Start run-tetragon before the agent or set TETRAGON_SOCKET and restart the agent");
        }
        bail!("no variant with a configured handler");
    }

    fn track(&mut self, spec: PatchSpec) -> Result<String> {
        let key = spec.fingerprint.clone();
        if !self.instances.contains_key(&key) {
            // Linux generates a fresh UUID on each read. Only allocate one when tracking starts.
            let instance_id = std::fs::read_to_string("/proc/sys/kernel/random/uuid")?
                .trim()
                .to_owned();
            let handle = self.handlers[spec.worker.as_str()].resolve_handle(&spec);
            log::info!(
                "package={} patch_id={} version={} instance_id={} worker={} handle={handle}",
                spec.package_id,
                spec.patch_id,
                spec.version,
                instance_id,
                spec.worker
            );
            self.instances.insert(
                key.clone(),
                PatchInstance {
                    instance_id,
                    spec: Box::new(spec),
                    handle,
                    owned: false,
                    removal_error: None,
                    report: None,
                },
            );
        }
        Ok(key)
    }

    /// Inspect before deletion and confirm absence before dropping the tracking record.
    /// Retire superseded variants after the replacement verifies its requested mode.
    pub async fn poll(&mut self, updates: &watch::Receiver<VpPolicy>) {
        self.refresh_status().await;
        self.withdraw(updates, true).await;
    }

    async fn withdraw(&mut self, updates: &watch::Receiver<VpPolicy>, include_unassigned: bool) {
        if updates.has_changed().unwrap_or(true) {
            return;
        }
        let retiring: HashSet<_> = self
            .instances
            .iter()
            .filter_map(|(key, instance)| {
                let retire = match self.packages.get(&instance.spec.package_id) {
                    None => include_unassigned,
                    Some(Err(_)) => false,
                    Some(Ok(selected)) => {
                        let replacement = &self.instances[selected];
                        (replacement.spec.variant != instance.spec.variant
                            || (instance.spec.worker == "ebpf" && selected != key))
                            && replacement.ready()
                    }
                };
                retire.then(|| key.clone())
            })
            .collect();
        let mut attempted = false;
        for (key, instance) in &mut self.instances {
            if !retiring.contains(key) {
                if self.packages.contains_key(&instance.spec.package_id) {
                    instance.removal_error = None;
                }
                continue;
            }
            if updates.has_changed().unwrap_or(true) {
                return;
            }
            let observation = &instance
                .report
                .as_ref()
                .expect("refreshed instance")
                .observation;
            if observation.status == PatchInstanceStatus::Missing {
                continue;
            }
            if !instance.owned {
                instance.removal_error =
                    Some("ownership unverified; manual cleanup required".into());
                continue;
            }
            if observation.status == PatchInstanceStatus::Unknown
                || observation.worker_internal_id.is_none()
            {
                instance.removal_error = Some("waiting for worker inventory".into());
                continue;
            }
            attempted = true;
            let handler = self
                .handlers
                .get_mut(instance.spec.worker.as_str())
                .expect("registered handler");
            instance.removal_error = Some(match handler.remove(&instance.handle).await {
                Ok(()) => "waiting for confirmed removal".into(),
                Err(err) => {
                    log::warn!("handle={} removal failed: {err:#}", instance.handle);
                    format!("{err:#}")
                }
            });
        }
        if attempted {
            self.refresh_status().await;
        }
        self.instances.retain(|key, instance| {
            let removed = retiring.contains(key)
                && instance
                    .report
                    .as_ref()
                    .is_some_and(|r| r.observation.status == PatchInstanceStatus::Missing);
            if removed {
                log::info!("confirmed removal handle={}", instance.handle);
            }
            !removed
        });
    }

    /// Withdraw unassigned packages and apply assigned patches missing in inventory.
    /// Stops submitting patches when a newer policy arrives.
    /// Refreshes status after any apply attempt.
    pub async fn process(&mut self, root: &Path, updates: &mut watch::Receiver<VpPolicy>) {
        let policy = updates.borrow_and_update().clone();
        let mut packages = BTreeMap::new();
        let mut context = SelectionContext::default();
        let mut requested = Vec::new();
        for id in &policy.packages {
            if packages.contains_key(id) {
                continue;
            }
            let selected = self
                .select(root, id, policy.modes.get(id).copied(), &mut context)
                .await;
            if updates.has_changed().unwrap_or(true) {
                return;
            }
            let result = selected
                .and_then(|spec| self.track(spec))
                .map_err(|err| format!("{err:#}"));
            match &result {
                Ok(key) => requested.push(key.clone()),
                Err(err) => log::warn!("package={id:?} VP processing failed: {err}"),
            }
            packages.insert(id.clone(), result);
        }
        self.verified.retain(|id, _| packages.contains_key(id));
        self.packages = packages;
        // A load failure for an assigned package is not a withdrawal.
        self.poll(updates).await;
        let mut attempted = false;
        for key in requested {
            if updates.has_changed().unwrap_or(true) {
                break;
            }
            let instance = self.instances.get_mut(&key).expect("resolved instance");
            if instance.report.as_ref().map(|s| s.observation.status)
                != Some(PatchInstanceStatus::Missing)
            {
                continue;
            }
            let handler = self
                .handlers
                .get_mut(instance.spec.worker.as_str())
                .expect("registered handler");
            attempted = true;
            match handler.apply(&instance.spec, &instance.handle).await {
                Ok(()) => instance.owned = true,
                Err(err) => log::warn!("handle={} apply failed: {err:#}", instance.handle),
            }
        }
        // An add can succeed even if its reply times out.
        if attempted {
            self.refresh_status().await;
            self.withdraw(updates, false).await;
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/patch.rs"]
mod tests;
