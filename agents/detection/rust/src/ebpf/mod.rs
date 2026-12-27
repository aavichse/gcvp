//! Native worker for trusted, locally staged Linux patch packages.
mod deployment;
mod hooks;
mod pins;
mod types;

use crate::patch::{
    HandlerId, Inventory, Observation, PatchHandler, PatchInstanceStatus as Status, PatchSpec, EBPF,
};
use anyhow::{ensure, Context, Result};
use deployment::{Deployment, Plan};
pub use hooks::Hook;
use hooks::{Resolved, Target};
use libbpf_rs::{Link, MapCore, MapFlags, MapType, Object, ObjectBuilder, OpenObject, Program};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    os::fd::{AsFd, AsRawFd},
    sync::{Arc, Mutex},
};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Slot {
    pub map: String,
    pub index: u32,
    pub program: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Field {
    pub name: String,
    pub member: String,
    pub map: String,
    pub index: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Config {
    pub attach: Vec<Hook>,
    pub tail_calls: Vec<Slot>,
    pub counters: Vec<String>,
    pub structures: Vec<Field>,
    pub arch: Option<String>,
}

#[derive(Default)]
pub struct EbpfHandler {
    registry: Arc<Mutex<BTreeMap<String, Runtime>>>,
    desired: Option<HashSet<String>>,
    pins: Option<Arc<pins::Store>>,
}

struct Runtime {
    id: String,
    spec: PatchSpec,
    // Each key is the ordered set of offsets required by this revision.
    deployments: BTreeMap<Vec<u32>, Deployment>,
    plan: Result<Plan>,
}

impl Runtime {
    fn new(spec: PatchSpec) -> Result<Self> {
        let id = std::fs::read_to_string("/proc/sys/kernel/random/uuid")?
            .trim()
            .to_owned();
        Ok(Self {
            id,
            plan: Plan::build(&spec),
            spec,
            deployments: BTreeMap::new(),
        })
    }

    fn reconcile(&mut self, active: bool) -> Observation {
        let mut reports = Vec::new();
        let mut errors = Vec::new();
        let mut missing = 0;
        let mut unknown = false;
        let mut groups = BTreeMap::<Vec<u32>, Vec<Resolved>>::new();
        match &self.plan {
            _ if !active => {}
            Err(e) => errors.push(format!("{e:#}")),
            Ok(plan) => {
                for hook in &plan.hooks {
                    match hook.resolve(&self.spec.native.structures) {
                        Ok(r) => groups.entry(r.layout.clone()).or_default().push(r),
                        Err(e) => {
                            if e.downcast_ref::<std::io::Error>()
                                .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
                            {
                                missing += 1;
                            }
                            errors.push(format!("{}: {e:#}", hook.program))
                        }
                    }
                }
                // Never expose a partial set of required entry points for a layout.
                if errors.is_empty() || !self.spec.native.structures.is_empty() {
                    for (layout, targets) in groups {
                        let result = match self.deployments.entry(layout.clone()) {
                            std::collections::btree_map::Entry::Occupied(mut entry) => {
                                entry.get_mut().extend(targets)
                            }
                            std::collections::btree_map::Entry::Vacant(entry) => {
                                Deployment::load(&self.spec, plan, &layout, targets).map(|d| {
                                    entry.insert(d);
                                })
                            }
                        };
                        if let Err(e) = result {
                            errors.push(format!("{e:#}"))
                        }
                    }
                }
            }
        }
        for (layout, d) in &self.deployments {
            match d.inspect(&self.spec.native, active, &mut errors) {
                Ok(mut data) => {
                    data["layout"] = json!(layout);
                    reports.push(data)
                }
                Err(e) => {
                    unknown = true;
                    errors.push(format!("{e:#}"))
                }
            }
        }
        let status = if unknown {
            Status::Unknown
        } else if !active && self.deployments.is_empty() {
            Status::Pending
        } else if errors.is_empty()
            && !reports.is_empty()
            && self.spec.mode == Some(crate::policy::Mode::Monitor)
        {
            Status::Monitoring
        } else if errors.is_empty() && !reports.is_empty() {
            Status::Enabled
        } else if !self.deployments.is_empty() {
            Status::Degraded
        } else if missing > 0 && missing == errors.len() {
            Status::Pending
        } else {
            Status::Error
        };
        Observation {
            status,
            worker_internal_id: Some(self.id.clone()),
            error: (!errors.is_empty()).then(|| errors.join("; ")),
            extended_info: serde_json::Map::from_iter([(
                "deployments".to_string(),
                Value::Array(reports),
            )]),
        }
    }
}

impl EbpfHandler {
    // Run all native operations under the same lock, off the agent's async thread.
    async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut BTreeMap<String, Runtime>) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let registry = self.registry.clone();
        tokio::task::spawn_blocking(move || {
            let mut state = registry
                .lock()
                .map_err(|_| anyhow::anyhow!("native registry unavailable"))?;
            f(&mut state)
        })
        .await?
    }
}

#[tonic::async_trait]
impl PatchHandler for EbpfHandler {
    fn worker(&self) -> HandlerId {
        EBPF
    }

    async fn init(&mut self) -> Result<()> {
        if let Some(root) = std::env::var_os("VP_EBPF_PIN_ROOT") {
            self.pins = Some(Arc::new(
                pins::Store::open(std::path::Path::new(&root)).context("open eBPF pin root")?,
            ));
        }
        Ok(())
    }

    async fn check_health(&mut self) -> Result<()> {
        ensure!(!self.registry.is_poisoned(), "native registry unavailable");
        Ok(())
    }

    fn set_desired(&mut self, handles: HashSet<String>) {
        self.desired = Some(handles);
    }
    fn resolve_handle(&self, spec: &PatchSpec) -> String {
        format!("ebpf-{}", spec.fingerprint)
    }
    async fn apply(&mut self, spec: &PatchSpec, handle: &str) -> Result<()> {
        ensure!(
            self.resolve_handle(spec) == handle,
            "revision handle mismatch"
        );
        let spec = spec.clone();
        let handle = handle.to_owned();
        self.run(move |state| {
            if let std::collections::btree_map::Entry::Vacant(entry) = state.entry(handle) {
                entry.insert(Runtime::new(spec)?);
            }
            // The manager immediately refreshes inventory after accepting a revision.
            Ok(())
        })
        .await
    }
    async fn inventory(&mut self) -> Result<Inventory> {
        let desired = self.desired.clone();
        let pins = self.pins.clone();
        self.run(move |state| {
            Ok(state
                .iter_mut()
                .map(|(key, ctx)| {
                    let active = desired.as_ref().is_none_or(|set| set.contains(key));
                    let mut report = ctx.reconcile(active);
                    if let Some(store) = &pins {
                        if active && matches!(report.status, Status::Enabled | Status::Monitoring) {
                            if let Err(e) = store.sync(ctx) {
                                report.status = Status::Degraded;
                                report.error = Some(format!("pin journal: {e:#}"));
                            }
                        }
                    }
                    (key.clone(), report)
                })
                .collect())
        })
        .await
    }
    async fn remove(&mut self, handle: &str) -> Result<()> {
        let handle = handle.to_owned();
        let pins = self.pins.clone();
        self.run(move |state| {
            if let (Some(store), Some(ctx)) = (&pins, state.get(&handle)) {
                store.cleanup(Some(&ctx.id))?;
            }
            // Drop private receipts before their object.
            state.remove(&handle);
            Ok(())
        })
        .await
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod php_package_tests;
