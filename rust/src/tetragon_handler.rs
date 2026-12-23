//! Map host-level patch instances to Tetragon's gRPC domain.
use crate::patch::{
    Inventory, Observation, PatchHandler, PatchInstanceStatus, PatchSpec, SelectionContext, When,
};
use crate::tetragon::{
    api::{TracingPolicyMode, TracingPolicyState, TracingPolicyStatus},
    TetragonClient,
};
use anyhow::{ensure, Context, Result};
use serde_json::{json, Map};
use serde_yaml_ng::Value;
use std::path::{Component, Path, PathBuf};

const DOMAIN: &str = "grpc";

pub struct TetragonHandler {
    socket: PathBuf,
    host_root: PathBuf,
    client: Option<TetragonClient>,
}

impl TetragonHandler {
    pub fn new(socket: PathBuf) -> Self {
        Self {
            socket,
            host_root: std::env::var_os("TETRAGON_HOST_ROOT")
                .unwrap_or_default()
                .into(),
            client: None,
        }
    }

    async fn client(&mut self) -> Result<&mut TetragonClient> {
        if self.client.is_none() {
            self.client = Some(TetragonClient::connect(&self.socket).await?);
        }
        Ok(self.client.as_mut().unwrap())
    }
}

// Resolve paths in the daemon's mount namespace only when rendering the policy.
// The original artifact and its fingerprint stay independent of deployment.
fn resolve_uprobe_paths(policy: &mut Value, root: &Path) -> Result<()> {
    if root.as_os_str().is_empty() || policy["spec"]["uprobes"].is_null() {
        return Ok(());
    }
    ensure!(root.is_absolute(), "TETRAGON_HOST_ROOT must be absolute");
    let probes = policy["spec"]["uprobes"]
        .as_sequence_mut()
        .context("expected a list of uprobes")?;
    for probe in probes {
        let path = Path::new(probe["path"].as_str().context("missing uprobe path")?);
        ensure!(
            path.is_absolute() && !path.components().any(|c| c == Component::ParentDir),
            "expected an absolute host uprobe path without '..': {}",
            path.display()
        );
        let resolved = root.join(path.strip_prefix("/")?);
        probe["path"] = Value::String(
            resolved
                .to_str()
                .context("invalid UTF-8 uprobe path")?
                .to_owned(),
        );
    }
    Ok(())
}

#[tonic::async_trait]
impl PatchHandler for TetragonHandler {
    fn worker(&self) -> &'static str {
        "tetragon"
    }

    async fn check_when(&mut self, when: &When, context: &mut SelectionContext) -> Result<bool> {
        const PROBE: &str = "uprobe_regs_change";
        if context.tetragon_uprobe_regs_change.is_none() {
            let result = async {
                self.client()
                    .await?
                    .probe_enabled(PROBE)
                    .await
                    .context("GetInfo probe")
            }
            .await;
            context.tetragon_uprobe_regs_change =
                Some(result.map_err(|error| format!("{error:#}")));
        }
        match context
            .tetragon_uprobe_regs_change
            .as_ref()
            .expect("probe result cached")
        {
            Ok(enabled) => Ok(*enabled == when.uprobe_regs_change),
            Err(error) => Err(anyhow::anyhow!("tetragon.{PROBE} unavailable: {error}")),
        }
    }

    fn start_incidents(
        &self,
        targets: tokio::sync::watch::Receiver<crate::incident::Targets>,
        reporter: crate::incident::Reporter,
    ) {
        tokio::spawn(crate::tetragon_events::run(
            self.socket.clone(),
            targets,
            reporter,
        ));
    }

    fn resolve_handle(&self, spec: &PatchSpec) -> String {
        format!(
            "gc-vp-{}-{}",
            spec.package_id.to_ascii_lowercase(),
            &spec.fingerprint[..32]
        )
    }

    async fn apply(&mut self, spec: &PatchSpec, name: &str) -> Result<()> {
        let mut policy: Value = serde_yaml_ng::from_slice(&spec.artifact)?;
        ensure!(
            policy["apiVersion"] == "cilium.io/v1alpha1"
                && policy["kind"] == "TracingPolicy"
                && policy["metadata"]["name"].is_string()
                && (policy["metadata"]["namespace"].is_null()
                    || policy["metadata"]["namespace"] == "")
                && policy["spec"].is_mapping(),
            "expected host-level TracingPolicy"
        );
        resolve_uprobe_paths(&mut policy, &self.host_root)?;
        policy["metadata"]["name"] = Value::String(name.to_owned());
        let yaml = serde_yaml_ng::to_string(&policy)?;
        self.client()
            .await?
            .add_tracing_policy(yaml, DOMAIN)
            .await?;
        log::info!("added Tetragon policy {name}");
        Ok(())
    }

    async fn remove(&mut self, handle: &str) -> Result<()> {
        self.client()
            .await?
            .delete_tracing_policy(handle, DOMAIN)
            .await?;
        Ok(())
    }

    async fn inventory(&mut self) -> Result<Inventory> {
        let response = self.client().await?.list_tracing_policies().await;
        log::debug!("ListTracingPolicies response: {response:?}");
        let policies = response?;
        let mut inventory = Inventory::new();
        for policy in policies {
            if policy.domain != DOMAIN
                || !policy.namespace.is_empty()
                || !policy.name.starts_with("gc-vp-")
            {
                continue;
            }
            let name = policy.name.clone();
            inventory
                .entry(name.clone())
                .and_modify(|entry| {
                    *entry = Observation::unknown(format!("ambiguous policy handle {name}"))
                })
                .or_insert_with(|| observation(policy));
        }
        Ok(inventory)
    }
}

fn instance_status(policy: &TracingPolicyStatus) -> PatchInstanceStatus {
    use PatchInstanceStatus as Status;
    use TracingPolicyMode::*;
    use TracingPolicyState::*;

    match policy.state() {
        TpStateLoadError | TpStateError => Status::Error,
        TpStatePartiallyEnabled => Status::Degraded,
        TpStateEnabled if !policy.error.is_empty() => Status::Degraded,
        TpStateEnabled => match policy.mode() {
            TpModeEnforce => Status::Enabled,
            TpModeMonitor | TpModeMonitorOnly => Status::Monitoring,
            TpModeUnknown => Status::Unknown,
        },
        TpStateLoading | TpStateUnloading => Status::Pending,
        TpStateSkipped => Status::Skipped,
        TpStateDisabled => Status::Disabled,
        TpStateUnknown => Status::Unknown,
    }
}

fn observation(policy: TracingPolicyStatus) -> Observation {
    let status = instance_status(&policy);
    let extended_info = Map::from_iter([
        ("state".into(), json!(policy.state().as_str_name())),
        ("state_code".into(), json!(policy.state)),
        ("mode".into(), json!(policy.mode().as_str_name())),
        ("mode_code".into(), json!(policy.mode)),
        ("sensors".into(), json!(policy.sensors)),
        (
            "kernel_memory_bytes".into(),
            json!(policy.kernel_memory_bytes),
        ),
        ("domain".into(), json!(policy.domain)),
        ("namespace".into(), json!(policy.namespace)),
    ]);
    Observation {
        status,
        worker_internal_id: Some(policy.id.to_string()),
        error: (!policy.error.is_empty()).then_some(policy.error),
        extended_info,
    }
}

#[cfg(test)]
#[path = "../tests/unit/tetragon_handler.rs"]
mod tests;
