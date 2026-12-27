//! Map host-level patch instances to Tetragon's gRPC domain.
mod client;
mod events;

pub use client::{api, TetragonClient};

use crate::patch::{
    HandlerId, Inventory, Observation, PatchHandler, PatchInstanceStatus, PatchSpec,
    SelectionContext, When, TETRAGON,
};
use anyhow::{ensure, Context, Result};
use api::{TracingPolicyMode, TracingPolicyState, TracingPolicyStatus};
use serde_json::{json, Map};
use serde_yaml_ng::Value;
use std::path::{Component, Path, PathBuf};

const DOMAIN: &str = "grpc";

pub(crate) struct TetragonHandler {
    socket: PathBuf,
    host_root: PathBuf,
    client: Option<TetragonClient>,
}

impl TetragonHandler {
    /// The bundled Docker launcher mounts the host filesystem under /host.
    /// An explicit socket can point to a native daemon with no mount prefix.
    pub(crate) fn new(storage: &Path) -> Self {
        let (socket, default_root) =
            match std::env::var_os("TETRAGON_SOCKET").filter(|s| !s.is_empty()) {
                Some(path) => (PathBuf::from(path), PathBuf::new()),
                None => (
                    storage.join("tetragon/tetragon.sock"),
                    PathBuf::from("/host"),
                ),
            };
        let host_root = std::env::var_os("TETRAGON_HOST_ROOT")
            .map(PathBuf::from)
            .unwrap_or(default_root);
        Self {
            socket,
            host_root,
            client: None,
        }
    }

    fn client(&mut self) -> Result<&mut TetragonClient> {
        self.client
            .as_mut()
            .context("Tetragon handler not initialized")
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

// A manifest label alone does not make a tracing policy non-enforcing.
// Check actions at every nesting level, including return selectors.
fn validate_monitor(value: &Value) -> Result<()> {
    match value {
        Value::Mapping(fields) => {
            for (key, child) in fields {
                if key
                    .as_str()
                    .is_some_and(|k| k.eq_ignore_ascii_case("action"))
                {
                    ensure!(
                        child.as_str() == Some("Post"),
                        "Tetragon monitor variants only allow Post actions"
                    );
                }
                validate_monitor(child)?;
            }
        }
        Value::Sequence(items) => {
            for item in items {
                validate_monitor(item)?;
            }
        }
        Value::Tagged(tagged) => validate_monitor(&tagged.value)?,
        _ => {}
    }
    Ok(())
}

#[tonic::async_trait]
impl PatchHandler for TetragonHandler {
    fn worker(&self) -> HandlerId {
        TETRAGON
    }

    async fn init(&mut self) -> Result<()> {
        log::info!("Connecting to Tetragon socket={}", self.socket.display());
        let mut client = TetragonClient::connect(&self.socket)
            .await
            .with_context(|| format!("Tetragon socket {}", self.socket.display()))?;
        let version = client.get_version().await.context("GetVersion")?;
        self.client = Some(client);
        log::info!("Connected to Tetragon version={version}");
        Ok(())
    }

    async fn check_health(&mut self) -> Result<()> {
        self.client()?.get_version().await.context("GetVersion")?;
        Ok(())
    }

    async fn check_when(&mut self, when: &When, context: &mut SelectionContext) -> Result<bool> {
        const PROBE: &str = "uprobe_regs_change";
        if context.tetragon_uprobe_regs_change.is_none() {
            let result = async {
                self.client()?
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
        tokio::spawn(events::run(self.socket.clone(), targets, reporter));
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
        if spec.mode == Some(crate::policy::Mode::Monitor) {
            validate_monitor(&policy["spec"])?;
        }
        resolve_uprobe_paths(&mut policy, &self.host_root)?;
        policy["metadata"]["name"] = Value::String(name.to_owned());
        let yaml = serde_yaml_ng::to_string(&policy)?;
        self.client()?.add_tracing_policy(yaml, DOMAIN).await?;
        log::info!("added Tetragon policy {name}");
        Ok(())
    }

    async fn remove(&mut self, handle: &str) -> Result<()> {
        self.client()?.delete_tracing_policy(handle, DOMAIN).await?;
        Ok(())
    }

    async fn inventory(&mut self) -> Result<Inventory> {
        let response = self.client()?.list_tracing_policies().await;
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
mod tests;
