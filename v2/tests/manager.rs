//! The set-policy flow in the patch manager: assignments, variant resolution and phases,
//! against a fake worker.

mod common;

use common::{GCONV, GCONV_FILES, GCONV_MANIFEST, GCONV_PATCH};
use darust::assignment::{Assignment, Phase, Reason};
use darust::grpc::api::{vp_control_client::VpControlClient, GetIncidentsRequest};
use darust::grpc::{incidents as read_ring, policy_status, report};
use darust::host::Host as Machine;
use darust::manager::{instance_name, PatchManager};
use darust::assignment::Instance;
use darust::patch::{FactValue, When, WorkerKind};
use darust::policy::{parse, Mode, Policy};
use darust::grpc::status as worker_status;
use darust::report::{Snapshot, BATCH, MAX_INCIDENTS, MAX_RECORDS, RING};
use darust::worker::{
    Counters, Health, Incident, IncidentSender, InstanceState, InstanceStatus, ProcessInfo, Worker,
    WorkerHealth, INCIDENT_CHANNEL,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};

/// What the fake worker holds and how it is told to behave.
#[derive(Default)]
struct Fake {
    /// The host fact `tetragon.uprobe_regs_change`. None: it cannot be read.
    regs_change: Option<bool>,
    /// The instances it holds, with the content they were loaded from.
    loaded: BTreeMap<String, (InstanceStatus, Vec<u8>)>,
    /// A load fails with this message and loads nothing.
    load_error: Option<String>,
    /// The status a newly loaded instance gets. None: enabled.
    load_status: Option<InstanceStatus>,
    remove_fails: bool,
    list_fails: bool,
    /// Every load and removal, in order.
    calls: Vec<String>,
    /// The instances it was given to load, by name.
    instances: BTreeMap<String, Instance>,
    /// The health it reports. None: healthy.
    health: Option<Health>,
    /// How many times it was asked for its health, and for what it holds.
    health_calls: usize,
    list_calls: usize,
    /// The counters it reports, by instance name. An instance that is not here has none.
    counters: BTreeMap<String, Counters>,
    /// The channel it was given for its incidents.
    sender: Option<IncidentSender>,
    /// The names of the facts it was asked about, one entry per question.
    asked: Vec<Vec<String>>,
}

struct FakeWorker(Arc<Mutex<Fake>>);

#[tonic::async_trait]
impl Worker for FakeWorker {
    fn kind(&self) -> WorkerKind {
        WorkerKind::Tetragon
    }

    async fn holds(&mut self, facts: &When) -> anyhow::Result<bool> {
        self.0.lock().unwrap().asked.push(facts.keys().cloned().collect());
        let Some(required) = facts.get("tetragon.uprobe_regs_change") else {
            return Ok(true);
        };
        match self.0.lock().unwrap().regs_change {
            Some(actual) => Ok(FactValue::Bool(actual) == *required),
            None => anyhow::bail!("tetragon.uprobe_regs_change cannot be read"),
        }
    }

    async fn load(&mut self, instance: &Instance) -> anyhow::Result<()> {
        let mut fake = self.0.lock().unwrap();
        if let Some(error) = &fake.load_error {
            anyhow::bail!("{error}");
        }
        let name = &instance.name;
        anyhow::ensure!(!fake.loaded.contains_key(name), "{name} is already loaded");
        fake.calls.push(format!("load {name}"));
        let status = fake.load_status.clone().unwrap_or(InstanceStatus::Enabled);
        // The worker is given the file as a path on disk and reads it itself.
        let content = std::fs::read(&instance.file)?;
        fake.loaded.insert(name.clone(), (status, content));
        fake.instances.insert(name.clone(), instance.clone());
        Ok(())
    }

    async fn remove(&mut self, name: &str) -> anyhow::Result<()> {
        let mut fake = self.0.lock().unwrap();
        anyhow::ensure!(!fake.remove_fails, "cannot remove {name}");
        fake.calls.push(format!("remove {name}"));
        fake.loaded.remove(name);
        Ok(())
    }

    async fn health(&mut self) -> WorkerHealth {
        let mut fake = self.0.lock().unwrap();
        fake.health_calls += 1;
        WorkerHealth {
            health: fake.health.clone().unwrap_or(Health::Healthy),
            description: "a fake worker".into(),
        }
    }

    async fn instances(&mut self) -> anyhow::Result<BTreeMap<String, InstanceState>> {
        let mut fake = self.0.lock().unwrap();
        fake.list_calls += 1;
        anyhow::ensure!(!fake.list_fails, "cannot list instances");
        Ok(fake
            .loaded
            .iter()
            .map(|(name, (status, _))| {
                let state = InstanceState {
                    status: status.clone(),
                    attached: 1,
                    targets: 1,
                    counters: fake.counters.get(name).cloned().unwrap_or_default(),
                };
                (name.clone(), state)
            })
            .collect())
    }

    fn attach(&mut self, incidents: IncidentSender) {
        self.0.lock().unwrap().sender = Some(incidents);
    }
}

/// A host with the gconv package in its storage and one fake Tetragon worker.
struct Host {
    manager: PatchManager,
    fake: Arc<Mutex<Fake>>,
    vp_dir: PathBuf,
}

impl Host {
    fn new(regs_change: Option<bool>) -> Self {
        let vp_dir = common::temp_dir("manager");
        common::write_package(&vp_dir, GCONV, GCONV_MANIFEST, GCONV_FILES);
        let fake = Arc::new(Mutex::new(Fake {
            regs_change,
            ..Fake::default()
        }));
        let mut manager = PatchManager::new(vp_dir.clone());
        manager.register(Box::new(FakeWorker(fake.clone())));
        Self {
            manager,
            fake,
            vp_dir,
        }
    }

    fn fake(&self) -> MutexGuard<'_, Fake> {
        self.fake.lock().unwrap()
    }

    /// Set a policy that selects the gconv patch.
    async fn set(&mut self, mode: &str, variant: Option<&str>) {
        self.manager.set_policy(gconv_policy(mode, variant)).await;
    }

    async fn set_empty(&mut self) {
        let policy = parse(r#"{"revision": 1, "packages": {}}"#).unwrap();
        self.manager.set_policy(policy).await;
    }

    /// The assignment of the gconv patch.
    fn assignment(&self) -> &Assignment {
        &self.manager.packages[GCONV].assignments[GCONV_PATCH]
    }

    /// Phase, reason, and the variant and file of the active instance. The file is given
    /// relative to the package directory.
    fn state(&self) -> (Phase, Reason, Option<(&str, &str)>) {
        let assignment = self.assignment();
        let package_dir = self.vp_dir.join(GCONV);
        (
            assignment.phase,
            assignment.reason,
            assignment.active.as_ref().map(|active| {
                let file = active.file.strip_prefix(&package_dir).unwrap();
                (active.variant.as_str(), file.to_str().unwrap())
            }),
        )
    }

    /// The names of the instances the worker holds.
    fn loaded(&self) -> Vec<String> {
        self.fake().loaded.keys().cloned().collect()
    }

    fn calls(&self) -> Vec<String> {
        self.fake().calls.clone()
    }

    fn enable(&self, name: &str) {
        self.fake().loaded.get_mut(name).unwrap().0 = InstanceStatus::Enabled;
    }

    /// The worker sends these incidents to the incident channel.
    fn raise(&self, incidents: Vec<Incident>) {
        let sender = self.fake().sender.clone().expect("the worker was registered");
        for incident in incidents {
            sender.send(incident);
        }
    }

    /// The worker sends these incidents, and the patch manager files them.
    fn file(&mut self, incidents: Vec<Incident>) {
        self.raise(incidents);
        self.manager.file_waiting();
    }
}

fn gconv_policy(mode: &str, variant: Option<&str>) -> Policy {
    let variant = variant.map_or(String::new(), |name| format!(r#", "variant": "{name}""#));
    parse(&format!(
        r#"{{"revision": 1, "packages": {{"{GCONV}": {{"{GCONV_PATCH}": {{"mode": "{mode}"{variant}}}}}}}}}"#
    ))
    .unwrap()
}

/// The instance names of the gconv patch, version 2.0.0.
fn name(mode: Mode, content: &str) -> String {
    instance_name(GCONV, GCONV_PATCH, "2.0.0", mode, content.as_bytes(), &Value::Null)
}
fn monitor() -> String {
    name(Mode::Monitor, "observe")
}
fn enforce_override() -> String {
    name(Mode::Enforce, "override")
}
fn enforce_kill() -> String {
    name(Mode::Enforce, "kill")
}

const OBSERVE: &str = "artifacts/observe-gconv.yaml";
const OVERRIDE: &str = "artifacts/override-gconv.yaml";
const KILL: &str = "artifacts/deny-gconv.yaml";

#[test]
fn an_instance_name_follows_the_patch_version_mode_and_file() {
    let base = monitor();
    assert!(base.starts_with("vp-cve-2024-2961-block-gconv-module-"), "{base}");
    assert_eq!(base, monitor());
    for other in [
        name(Mode::Enforce, "observe"),
        name(Mode::Monitor, "other content"),
        instance_name(GCONV, GCONV_PATCH, "2.0.1", Mode::Monitor, b"observe", &Value::Null),
        instance_name(GCONV, "other-patch", "2.0.0", Mode::Monitor, b"observe", &Value::Null),
        instance_name("CVE-2024-0582", GCONV_PATCH, "2.0.0", Mode::Monitor, b"observe", &Value::Null),
        // Options are part of the name, whatever the order of their keys.
        instance_name(GCONV, GCONV_PATCH, "2.0.0", Mode::Monitor, b"observe", &serde_json::json!({"a": 1})),
    ] {
        assert_ne!(base, other);
    }
    let options = |text: &str| serde_json::from_str::<Value>(text).unwrap();
    assert_eq!(
        instance_name(GCONV, GCONV_PATCH, "2.0.0", Mode::Monitor, b"x", &options(r#"{"a": 1, "b": [2]}"#)),
        instance_name(GCONV, GCONV_PATCH, "2.0.0", Mode::Monitor, b"x", &options(r#"{"b": [2], "a": 1}"#)),
    );
}

#[tokio::test]
async fn a_new_patch_is_installed() {
    let mut host = Host::new(Some(true));
    host.set("monitor", None).await;

    assert_eq!(
        host.state(),
        (Phase::Stable, Reason::Install, Some(("override", OBSERVE)))
    );
    let assignment = host.assignment();
    assert_eq!(assignment.requested.mode, Mode::Monitor);
    assert!(assignment.candidate.is_none());
    assert!(assignment.error.is_none());
    let active = assignment.active.as_ref().unwrap();
    assert_eq!(active.name, monitor());
    assert_eq!(active.mode, Mode::Monitor);
    assert_eq!(active.package_version, "2.0.0");
    assert_eq!(active.worker, WorkerKind::Tetragon);
    assert_eq!(active.patch, "CVE-2024-2961/block-gconv-module");
    assert_eq!(active.file, host.vp_dir.join(GCONV).join(OBSERVE));
    assert_eq!(active.options, Value::Null);

    // The worker holds exactly that instance, loaded from the monitor file, and it was
    // given the instance itself.
    assert_eq!(host.loaded(), [monitor()]);
    assert_eq!(host.fake().loaded[&monitor()].1, b"observe");
    assert_eq!(&host.fake().instances[&monitor()], active);
    assert_eq!(host.manager.policy.as_ref().unwrap().revision, 1);
}

#[tokio::test]
async fn the_agent_selects_the_first_variant_that_fits() {
    let mut host = Host::new(Some(true));
    host.set("enforce", None).await;
    assert_eq!(
        host.state(),
        (Phase::Stable, Reason::Install, Some(("override", OVERRIDE)))
    );

    let mut host = Host::new(Some(false));
    host.set("enforce", None).await;
    assert_eq!(
        host.state(),
        (Phase::Stable, Reason::Install, Some(("kill", KILL)))
    );
    assert_eq!(host.loaded(), [enforce_kill()]);
}

#[tokio::test]
async fn promotion_and_rollback_keep_the_variant_and_swap_the_file() {
    let mut host = Host::new(Some(true));
    host.set("monitor", None).await;

    host.set("enforce", None).await;
    assert_eq!(
        host.state(),
        (Phase::Stable, Reason::Promote, Some(("override", OVERRIDE)))
    );
    assert_eq!(host.loaded(), [enforce_override()]);

    host.set("monitor", None).await;
    assert_eq!(
        host.state(),
        (Phase::Stable, Reason::Rollback, Some(("override", OBSERVE)))
    );
    assert_eq!(host.loaded(), [monitor()]);

    // Each old instance was removed only after its replacement was loaded.
    assert_eq!(
        host.calls(),
        [
            format!("load {}", monitor()),
            format!("load {}", enforce_override()),
            format!("remove {}", monitor()),
            format!("load {}", monitor()),
            format!("remove {}", enforce_override()),
        ]
    );
}

#[tokio::test]
async fn the_active_instance_stays_until_the_candidate_is_enabled() {
    let mut host = Host::new(Some(true));
    host.fake().load_status = Some(InstanceStatus::Loading);

    // First install: nothing is in effect while the candidate loads.
    host.set("monitor", None).await;
    assert_eq!(host.state(), (Phase::Switching, Reason::Install, None));
    assert_eq!(host.assignment().candidate.as_ref().unwrap().name, monitor());
    host.manager.check().await;
    assert_eq!(host.state(), (Phase::Switching, Reason::Install, None));

    host.enable(&monitor());
    host.manager.check().await;
    assert_eq!(
        host.state(),
        (Phase::Stable, Reason::Install, Some(("override", OBSERVE)))
    );

    // Promotion: both are loaded, and the monitor instance stays in effect.
    host.set("enforce", None).await;
    assert_eq!(
        host.state(),
        (Phase::Switching, Reason::Promote, Some(("override", OBSERVE)))
    );
    assert_eq!(
        host.assignment().candidate.as_ref().unwrap().name,
        enforce_override()
    );
    let mut both = vec![monitor(), enforce_override()];
    both.sort();
    assert_eq!(host.loaded(), both);
    host.manager.check().await;
    assert_eq!(host.loaded(), both);

    host.enable(&enforce_override());
    host.manager.check().await;
    assert_eq!(
        host.state(),
        (Phase::Stable, Reason::Promote, Some(("override", OVERRIDE)))
    );
    assert_eq!(host.loaded(), [enforce_override()]);
}

#[tokio::test]
async fn a_changed_host_fact_reselects_the_variant() {
    let mut host = Host::new(Some(true));
    host.set("enforce", None).await;

    host.fake().regs_change = Some(false);
    host.manager.check().await;
    assert_eq!(
        host.state(),
        (Phase::Stable, Reason::Reselect, Some(("kill", KILL)))
    );
    assert_eq!(host.loaded(), [enforce_kill()]);
}

#[tokio::test]
async fn another_variant_with_the_same_file_reloads_nothing() {
    let mut host = Host::new(Some(true));
    host.set("monitor", None).await;

    // Both variants share the monitor file, so the instance is the same one.
    host.fake().regs_change = Some(false);
    host.manager.check().await;
    assert_eq!(
        host.state(),
        (Phase::Stable, Reason::Install, Some(("kill", OBSERVE)))
    );
    assert_eq!(host.calls(), [format!("load {}", monitor())]);
}

#[tokio::test]
async fn a_new_package_version_is_a_new_instance() {
    let mut host = Host::new(Some(true));
    host.set("monitor", None).await;

    let manifest = GCONV_MANIFEST.replace("version: 2.0.0", "version: 2.1.0");
    common::write_package(&host.vp_dir, GCONV, &manifest, GCONV_FILES);
    host.manager.check().await;

    let newer = instance_name(GCONV, GCONV_PATCH, "2.1.0", Mode::Monitor, b"observe", &Value::Null);
    assert_eq!(
        host.state(),
        (Phase::Stable, Reason::Reselect, Some(("override", OBSERVE)))
    );
    assert_eq!(host.assignment().active.as_ref().unwrap().package_version, "2.1.0");
    assert_eq!(host.loaded(), [newer]);
}

#[tokio::test]
async fn a_fact_that_cannot_be_read_removes_nothing() {
    let mut host = Host::new(Some(true));
    host.set("enforce", None).await;

    host.fake().regs_change = None;
    host.manager.check().await;
    let (phase, _, active) = host.state();
    assert_eq!(phase, Phase::Unresolved);
    assert_eq!(active, Some(("override", OVERRIDE)));
    assert_eq!(
        host.assignment().error.as_deref(),
        Some("variant override: tetragon.uprobe_regs_change cannot be read")
    );
    assert_eq!(host.loaded(), [enforce_override()]);

    // A new policy cannot be resolved either, and still nothing is removed.
    host.set("monitor", None).await;
    assert_eq!(host.assignment().phase, Phase::Unresolved);
    assert_eq!(host.loaded(), [enforce_override()]);

    host.fake().regs_change = Some(true);
    host.manager.check().await;
    assert_eq!(
        host.state(),
        (Phase::Stable, Reason::Rollback, Some(("override", OBSERVE)))
    );
    assert!(host.assignment().error.is_none());
    assert_eq!(host.loaded(), [monitor()]);
}

#[tokio::test]
async fn a_variant_named_in_the_policy_replaces_the_agents_choice() {
    // The agent would select `override` here.
    let mut host = Host::new(Some(true));
    host.set("enforce", Some("kill")).await;
    assert_eq!(
        host.state(),
        (Phase::Stable, Reason::Install, Some(("kill", KILL)))
    );

    // Dropping the name gives the choice back to the agent.
    host.set("enforce", None).await;
    assert_eq!(
        host.state(),
        (Phase::Stable, Reason::Reselect, Some(("override", OVERRIDE)))
    );
}

#[tokio::test]
async fn a_named_variant_that_does_not_fit_is_not_applicable() {
    // `override` needs the fact to be true, and there is no fallback to `kill`.
    let mut host = Host::new(Some(false));
    host.set("enforce", Some("override")).await;
    assert_eq!(host.state(), (Phase::NotApplicable, Reason::Install, None));
    assert!(host.assignment().error.is_none());
    assert!(host.loaded().is_empty());
}

#[tokio::test]
async fn not_applicable_removes_the_active_instance() {
    let mut host = Host::new(Some(true));
    host.set("enforce", Some("override")).await;
    assert_eq!(host.loaded(), [enforce_override()]);

    host.fake().regs_change = Some(false);
    host.manager.check().await;
    assert_eq!(host.assignment().phase, Phase::NotApplicable);
    assert!(host.assignment().active.is_none());
    assert!(host.loaded().is_empty());

    // It is checked again on every pass.
    host.fake().regs_change = Some(true);
    host.manager.check().await;
    assert_eq!(
        host.state(),
        (Phase::Stable, Reason::Install, Some(("override", OVERRIDE)))
    );
}

#[tokio::test]
async fn unknown_names_are_unresolved() {
    let mut host = Host::new(Some(true));
    host.set("enforce", Some("nope")).await;
    assert_eq!(host.assignment().phase, Phase::Unresolved);
    assert_eq!(
        host.assignment().error.as_deref(),
        Some("patch block-gconv-module does not define variant nope")
    );

    let policy = parse(
        r#"{"revision": 2, "packages": {
            "CVE-2024-2961": {"no-such-patch": {"mode": "monitor"}},
            "CVE-2099-0001": {"p": {"mode": "monitor"}},
            "../escape": {"p": {"mode": "monitor"}}
        }}"#,
    )
    .unwrap();
    host.manager.set_policy(policy).await;

    let error = |package: &str, patch: &str| {
        let assignment = &host.manager.packages[package].assignments[patch];
        assert_eq!(assignment.phase, Phase::Unresolved, "{package}/{patch}");
        assignment.error.clone().unwrap()
    };
    assert_eq!(
        error(GCONV, "no-such-patch"),
        "package CVE-2024-2961 version 2.0.0 does not define patch no-such-patch"
    );
    assert!(error("CVE-2099-0001", "p").starts_with("the package cannot be read: read "));
    assert!(error("../escape", "p").contains("invalid package ID"));
    assert!(host.loaded().is_empty());
}

#[tokio::test]
async fn a_rejected_load_keeps_the_active_instance_and_is_retried() {
    let mut host = Host::new(Some(true));
    host.set("monitor", None).await;

    host.fake().load_error = Some("rejected by the verifier".into());
    host.set("enforce", None).await;
    assert_eq!(
        host.state(),
        (Phase::SwitchFailed, Reason::Promote, Some(("override", OBSERVE)))
    );
    assert_eq!(
        host.assignment().error.as_deref(),
        Some("rejected by the verifier")
    );
    assert!(host.assignment().candidate.is_none());
    assert_eq!(host.loaded(), [monitor()]);

    // Still failing on the next check.
    host.manager.check().await;
    assert_eq!(host.assignment().phase, Phase::SwitchFailed);
    assert_eq!(host.loaded(), [monitor()]);

    host.fake().load_error = None;
    host.manager.check().await;
    assert_eq!(
        host.state(),
        (Phase::Stable, Reason::Promote, Some(("override", OVERRIDE)))
    );
    assert!(host.assignment().error.is_none());
    assert_eq!(host.loaded(), [enforce_override()]);
}

#[tokio::test]
async fn a_candidate_the_worker_reports_broken_is_removed_and_retried() {
    let mut host = Host::new(Some(true));
    host.fake().load_status = Some(InstanceStatus::Error("no such symbol".into()));
    host.set("monitor", None).await;
    assert_eq!(host.state(), (Phase::SwitchFailed, Reason::Install, None));
    assert_eq!(host.assignment().error.as_deref(), Some("no such symbol"));
    assert!(host.loaded().is_empty(), "the broken instance is removed");

    host.fake().load_status = None;
    host.manager.check().await;
    assert_eq!(
        host.state(),
        (Phase::Stable, Reason::Install, Some(("override", OBSERVE)))
    );
}

#[tokio::test]
async fn a_patch_that_leaves_the_policy_loses_its_assignment_and_instance() {
    let mut host = Host::new(Some(true));
    host.set("enforce", None).await;

    host.set_empty().await;
    assert!(host.manager.packages.is_empty());
    assert!(host.loaded().is_empty());
    assert!(host.manager.retiring.is_empty());
    assert!(host.manager.policy.as_ref().unwrap().packages.is_empty());
}

#[tokio::test]
async fn a_failed_removal_is_tried_again() {
    let mut host = Host::new(Some(true));
    host.set("monitor", None).await;

    host.fake().remove_fails = true;
    host.set_empty().await;
    assert!(host.manager.packages.is_empty());
    assert_eq!(host.loaded(), [monitor()]);
    assert_eq!(host.manager.retiring.len(), 1);

    host.fake().remove_fails = false;
    host.manager.check().await;
    assert!(host.loaded().is_empty());
    assert!(host.manager.retiring.is_empty());
}

#[tokio::test]
async fn an_instance_awaiting_removal_is_taken_back_when_wanted_again() {
    let mut host = Host::new(Some(true));
    host.set("monitor", None).await;

    // The promotion works, but the monitor instance cannot be removed.
    host.fake().remove_fails = true;
    host.set("enforce", None).await;
    assert_eq!(host.assignment().phase, Phase::Stable);
    assert_eq!(host.manager.retiring.len(), 1);

    // Rolling back wants that same instance: it is not loaded a second time.
    host.set("monitor", None).await;
    assert_eq!(
        host.state(),
        (Phase::Stable, Reason::Rollback, Some(("override", OBSERVE)))
    );
    let loads = host
        .calls()
        .iter()
        .filter(|call| **call == format!("load {}", monitor()))
        .count();
    assert_eq!(loads, 1);
}

#[tokio::test]
async fn an_active_instance_that_disappears_is_installed_again() {
    let mut host = Host::new(Some(true));
    host.set("enforce", None).await;

    host.fake().loaded.clear();
    host.manager.check().await;
    assert_eq!(
        host.state(),
        (Phase::Stable, Reason::Install, Some(("override", OVERRIDE)))
    );
    assert_eq!(host.loaded(), [enforce_override()]);
}

#[tokio::test]
async fn a_worker_that_cannot_be_reached_is_missing_information() {
    let mut host = Host::new(Some(true));
    host.set("monitor", None).await;

    // Nothing is loaded and nothing is removed while the worker cannot answer.
    host.fake().list_fails = true;
    host.set("enforce", None).await;
    let (phase, _, active) = host.state();
    assert_eq!(phase, Phase::Unresolved);
    assert_eq!(active, Some(("override", OBSERVE)));
    assert_eq!(
        host.assignment().error.as_deref(),
        Some("the tetragon worker cannot be reached: cannot list instances")
    );
    assert!(host.assignment().candidate.is_none());
    assert_eq!(host.loaded(), [monitor()]);

    // Dropping the patch waits too: the instance is removed once the worker answers.
    host.fake().list_fails = false;
    host.manager.check().await;
    assert_eq!(
        host.state(),
        (Phase::Stable, Reason::Promote, Some(("override", OVERRIDE)))
    );
    assert!(host.assignment().error.is_none());
    assert_eq!(host.loaded(), [enforce_override()]);
}

#[tokio::test]
async fn an_armed_candidate_completes_the_switch() {
    // Armed: ready, with no target on the host yet. It is in effect.
    let mut host = Host::new(Some(true));
    host.fake().load_status = Some(InstanceStatus::Armed);
    host.set("monitor", None).await;
    assert_eq!(
        host.state(),
        (Phase::Stable, Reason::Install, Some(("override", OBSERVE)))
    );

    host.set("enforce", None).await;
    assert_eq!(
        host.state(),
        (Phase::Stable, Reason::Promote, Some(("override", OVERRIDE)))
    );
    assert_eq!(host.loaded(), [enforce_override()]);
}

#[tokio::test]
async fn options_reach_the_worker_and_changing_them_is_a_new_instance() {
    let mut host = Host::new(Some(true));
    let with_options = |hook: &str| {
        GCONV_MANIFEST.replace(
            "          enforce: artifacts/deny-gconv.yaml\n",
            &format!("          enforce: artifacts/deny-gconv.yaml\n        options: {{hook: {hook}, depth: 2}}\n"),
        )
    };
    common::write_package(&host.vp_dir, GCONV, &with_options("entry"), GCONV_FILES);
    host.set("enforce", Some("kill")).await;

    let options = serde_json::json!({"hook": "entry", "depth": 2});
    let first = instance_name(GCONV, GCONV_PATCH, "2.0.0", Mode::Enforce, b"kill", &options);
    assert_eq!(host.assignment().active.as_ref().unwrap().name, first);
    assert_eq!(host.fake().instances[&first].options, options);

    // Same file, other options: another instance, and the first one is removed.
    common::write_package(&host.vp_dir, GCONV, &with_options("return"), GCONV_FILES);
    host.manager.check().await;
    let options = serde_json::json!({"hook": "return", "depth": 2});
    let second = instance_name(GCONV, GCONV_PATCH, "2.0.0", Mode::Enforce, b"kill", &options);
    assert_ne!(first, second);
    assert_eq!(host.state().1, Reason::Reselect);
    assert_eq!(host.loaded(), [second]);
}

#[tokio::test]
async fn without_a_worker_a_tetragon_patch_is_unresolved() {
    let vp_dir = common::temp_dir("manager");
    common::write_package(&vp_dir, GCONV, GCONV_MANIFEST, GCONV_FILES);
    let mut manager = PatchManager::new(vp_dir);
    manager.set_policy(gconv_policy("monitor", None)).await;

    let assignment = &manager.packages[GCONV].assignments[GCONV_PATCH];
    assert_eq!(assignment.phase, Phase::Unresolved);
    assert_eq!(
        assignment.error.as_deref(),
        Some("the tetragon worker is not available")
    );
}

#[tokio::test]
async fn an_ebpf_only_patch_is_not_applicable() {
    let mut host = Host::new(Some(true));
    let manifest = GCONV_MANIFEST
        .replace("worker: tetragon", "worker: ebpf")
        .replace("tetragon.uprobe_regs_change", "ebpf.btf");
    common::write_package(&host.vp_dir, GCONV, &manifest, GCONV_FILES);

    host.set("enforce", None).await;
    assert_eq!(host.state(), (Phase::NotApplicable, Reason::Install, None));
    assert!(host.loaded().is_empty());
}

#[tokio::test]
async fn patches_are_independent() {
    let mut host = Host::new(Some(true));
    let io_uring = "\
apiVersion: vp/v2
kind: Package
id: CVE-2024-0582
version: 2.0.0
summary: io_uring provided buffer ring use-after-free
patches:
  - name: block-pbuf-ring
    summary: Refuse provided buffer ring registration
    artifacts:
      monitor: artifacts/observe.yaml
    variants:
      - name: deny
        worker: tetragon
        artifacts:
          enforce: artifacts/deny.yaml
  - name: block-io-uring
    summary: Refuse io_uring altogether
    variants:
      - name: deny
        worker: tetragon
        artifacts:
          enforce: artifacts/deny-all.yaml
          monitor: artifacts/observe-all.yaml
";
    common::write_package(
        &host.vp_dir,
        "CVE-2024-0582",
        io_uring,
        &[
            ("artifacts/observe.yaml", "a"),
            ("artifacts/deny.yaml", "b"),
            ("artifacts/deny-all.yaml", "c"),
            ("artifacts/observe-all.yaml", "d"),
        ],
    );
    // Two patches of one CVE in different modes, a patch of another CVE that cannot be
    // resolved, and a package that does not exist.
    let policy = parse(
        r#"{"revision": 3, "packages": {
            "CVE-2024-0582": {
                "block-pbuf-ring": {"mode": "enforce"},
                "block-io-uring": {"mode": "monitor"}
            },
            "CVE-2024-2961": {"block-gconv-module": {"mode": "enforce", "variant": "nope"}},
            "CVE-2099-0001": {"p": {"mode": "enforce"}}
        }}"#,
    )
    .unwrap();
    host.manager.set_policy(policy).await;

    let io_uring = &host.manager.packages["CVE-2024-0582"].assignments;
    let pbuf = &io_uring["block-pbuf-ring"];
    let all = &io_uring["block-io-uring"];
    assert_eq!((pbuf.phase, all.phase), (Phase::Stable, Phase::Stable));
    assert!(pbuf.active.as_ref().unwrap().file.ends_with("artifacts/deny.yaml"));
    assert!(all.active.as_ref().unwrap().file.ends_with("artifacts/observe-all.yaml"));
    assert_eq!(host.assignment().phase, Phase::Unresolved);
    assert_eq!(host.loaded().len(), 2);

    // Dropping one patch leaves the other alone.
    let policy = parse(
        r#"{"revision": 4, "packages": {
            "CVE-2024-0582": {"block-io-uring": {"mode": "monitor"}}
        }}"#,
    )
    .unwrap();
    host.manager.set_policy(policy).await;
    assert_eq!(
        host.manager.packages.keys().collect::<Vec<_>>(),
        ["CVE-2024-0582"]
    );
    let remaining = &host.manager.packages["CVE-2024-0582"].assignments;
    assert_eq!(remaining.keys().collect::<Vec<_>>(), ["block-io-uring"]);
    assert_eq!(
        host.loaded(),
        [remaining["block-io-uring"].active.as_ref().unwrap().name.clone()]
    );
}

#[tokio::test]
async fn the_policy_status_reports_each_patch_with_its_assignment() {
    let mut host = Host::new(Some(true));
    let status = policy_status(&host.manager);
    assert_eq!(status.revision, None);
    assert!(status.patches.is_empty());

    // A switch under way: the monitor instance is active, the enforce one is loading.
    host.set("monitor", None).await;
    host.fake().load_status = Some(InstanceStatus::Loading);
    host.set("enforce", Some("kill")).await;

    let status = policy_status(&host.manager);
    assert_eq!(status.revision, Some(1));
    let [patch] = status.patches.as_slice() else {
        panic!("expected one patch: {status:?}")
    };
    assert_eq!((patch.package.as_str(), patch.patch.as_str()), (GCONV, GCONV_PATCH));
    assert_eq!(patch.package_version.as_deref(), Some("2.0.0"));
    let assignment = patch.assignment.as_ref().unwrap();
    assert_eq!(assignment.mode, "enforce");
    assert_eq!(assignment.variant.as_deref(), Some("kill"));
    assert_eq!(assignment.phase, "Switching");
    assert_eq!(assignment.reason, "Promote");
    assert_eq!(assignment.error, None);

    let active = assignment.active.as_ref().unwrap();
    assert_eq!(active.name, monitor());
    assert_eq!(active.worker, "tetragon");
    assert_eq!(active.package_version, "2.0.0");
    assert_eq!(active.variant, "override");
    assert_eq!(active.mode, "monitor");
    assert_eq!(active.patch, "CVE-2024-2961/block-gconv-module");
    assert_eq!(
        active.file,
        host.vp_dir.join(GCONV).join(OBSERVE).display().to_string()
    );
    assert_eq!(active.options, None);

    let candidate = assignment.candidate.as_ref().unwrap();
    assert_eq!(candidate.name, enforce_kill());
    assert_eq!(candidate.variant, "kill");
    assert_eq!(candidate.mode, "enforce");
    assert!(candidate.file.ends_with(KILL));
    assert!(status.retiring.is_empty());

    // An instance that cannot be removed is reported as awaiting removal.
    host.enable(&enforce_kill());
    host.fake().remove_fails = true;
    host.manager.check().await;
    let status = policy_status(&host.manager);
    let assignment = status.patches[0].assignment.as_ref().unwrap();
    assert_eq!(assignment.phase, "Stable");
    assert_eq!(assignment.active.as_ref().unwrap().name, enforce_kill());
    assert!(assignment.candidate.is_none());
    assert_eq!(status.retiring.len(), 1);
    assert_eq!(status.retiring[0].name, monitor());

    // Once the removal succeeds, nothing is awaiting removal.
    host.fake().remove_fails = false;
    host.manager.check().await;
    assert!(policy_status(&host.manager).retiring.is_empty());

    // A failed switch carries its error.
    host.fake().load_error = Some("rejected".into());
    host.set("monitor", None).await;
    let status = policy_status(&host.manager);
    let assignment = status.patches[0].assignment.as_ref().unwrap();
    assert_eq!(assignment.phase, "SwitchFailed");
    assert_eq!(assignment.reason, "Rollback");
    assert_eq!(assignment.error.as_deref(), Some("rejected"));
    assert_eq!(assignment.active.as_ref().unwrap().name, enforce_kill());
}

#[tokio::test]
async fn health_is_asked_first_and_an_unreachable_worker_is_not_called_again() {
    let mut host = Host::new(Some(true));
    host.set("monitor", None).await;

    // One lock at a time: two guards in one statement would wait for each other.
    let counts = |host: &Host| {
        let fake = host.fake();
        (fake.health_calls, fake.list_calls, fake.calls.len())
    };
    let before = counts(&host);
    host.fake().health = Some(Health::Unreachable("the daemon is down".into()));
    host.set("enforce", None).await;

    // Asked once for its health, and for nothing else: no listing, no load, no removal.
    let after = counts(&host);
    assert_eq!(after, (before.0 + 1, before.1, before.2));

    // Missing information: the patch is unresolved and what is loaded stays.
    let (phase, _, active) = host.state();
    assert_eq!(phase, Phase::Unresolved);
    assert_eq!(active, Some(("override", OBSERVE)));
    assert_eq!(
        host.assignment().error.as_deref(),
        Some("the tetragon worker cannot be reached: the daemon is down")
    );
    assert_eq!(host.loaded(), [monitor()]);

    // A removal waits too.
    host.set_empty().await;
    assert_eq!(host.manager.retiring.len(), 1);
    assert_eq!(host.loaded(), [monitor()]);

    // It is asked again on the next check, and recovers without anything else.
    host.fake().health = None;
    host.manager.check().await;
    assert!(host.manager.retiring.is_empty());
    assert!(host.loaded().is_empty());
}

#[tokio::test]
async fn a_degraded_worker_is_still_used() {
    let mut host = Host::new(Some(true));
    host.fake().health = Some(Health::Degraded("events are not delivered".into()));
    host.set("enforce", None).await;
    assert_eq!(
        host.state(),
        (Phase::Stable, Reason::Install, Some(("override", OVERRIDE)))
    );

    let (kind, record) = host.manager.worker_health().remove(0);
    let record = record.unwrap();
    assert_eq!(kind, WorkerKind::Tetragon);
    assert_eq!(record.health, Health::Degraded("events are not delivered".into()));
    assert_eq!(record.instances, Some(1));
}

#[tokio::test]
async fn the_health_record_keeps_since_until_the_health_changes() {
    let mut host = Host::new(Some(true));
    // Registered, and not asked yet.
    assert!(host.manager.worker_health()[0].1.is_none());
    assert_eq!(worker_status(&host.manager).workers[0].health, "Unknown");

    host.manager.check().await;
    let first = host.manager.worker_health()[0].1.unwrap().clone();
    assert_eq!(first.health, Health::Healthy);
    assert_eq!(first.description, "a fake worker");
    assert_eq!(first.instances, Some(0));
    assert_eq!(first.since, first.checked);

    // Same health on the next check: "since" stays, "checked" moves.
    std::thread::sleep(std::time::Duration::from_millis(5));
    host.manager.check().await;
    let second = host.manager.worker_health()[0].1.unwrap().clone();
    assert_eq!(second.since, first.since);
    assert!(second.checked > first.checked);

    // Another health: "since" moves. A new reason alone does not move it.
    std::thread::sleep(std::time::Duration::from_millis(5));
    host.fake().health = Some(Health::Unreachable("down".into()));
    host.manager.check().await;
    let down = host.manager.worker_health()[0].1.unwrap().clone();
    assert!(down.since > second.since);
    assert_eq!(down.instances, None, "it cannot say what it holds");
    std::thread::sleep(std::time::Duration::from_millis(5));
    host.fake().health = Some(Health::Unreachable("still down".into()));
    host.manager.check().await;
    let still = host.manager.worker_health()[0].1.unwrap().clone();
    assert_eq!(still.since, down.since);
    assert_eq!(still.health, Health::Unreachable("still down".into()));
}

#[tokio::test]
async fn a_healthy_worker_that_cannot_list_counts_as_unreachable() {
    let mut host = Host::new(Some(true));
    host.fake().list_fails = true;
    host.manager.check().await;
    let record = host.manager.worker_health()[0].1.unwrap().clone();
    assert_eq!(record.health, Health::Unreachable("cannot list instances".into()));
    assert_eq!(record.instances, None);
}

#[tokio::test]
async fn the_worker_status_reports_health_reason_times_and_instances() {
    let mut host = Host::new(Some(true));
    host.set("monitor", None).await;

    let status = worker_status(&host.manager);
    let [worker] = status.workers.as_slice() else {
        panic!("expected one worker: {status:?}")
    };
    assert_eq!(worker.worker, "tetragon");
    assert_eq!(worker.health, "Healthy");
    assert_eq!(worker.reason, None);
    assert_eq!(worker.description.as_deref(), Some("a fake worker"));
    // One instance was loaded during the check; the count is from the last listing.
    assert_eq!(worker.instances, Some(1));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let (since, checked) = (worker.since_unix.unwrap(), worker.checked_unix.unwrap());
    assert!(since <= checked && checked <= now && now - checked < 60);

    host.fake().health = Some(Health::Unreachable("the daemon is down".into()));
    host.manager.check().await;
    let status = worker_status(&host.manager);
    assert_eq!(status.workers[0].health, "Unreachable");
    assert_eq!(status.workers[0].reason.as_deref(), Some("the daemon is down"));
    assert_eq!(status.workers[0].instances, None);
}

const GCONV_ID: &str = "CVE-2024-2961/block-gconv-module";

fn counted(counters: &[(&str, u64)]) -> Counters {
    counters.iter().map(|(name, value)| ((*name).to_owned(), *value)).collect()
}

/// A hit raised by the instance called `instance`, by the process `pid` of `binary`.
fn hit(instance: &str, binary: &str, pid: u32) -> Incident {
    Incident {
        instance: instance.to_owned(),
        time: std::time::SystemTime::now(),
        action: "post".into(),
        process: Some(ProcessInfo {
            pid: Some(pid),
            uid: Some(1000),
            binary: binary.to_owned(),
        }),
        parent: None,
        detail: BTreeMap::from([("symbol".to_owned(), "gconv".to_owned())]),
    }
}

fn snapshot(name: String, variant: &str, mode: Mode) -> Snapshot {
    Snapshot {
        name,
        package_version: "2.0.0".into(),
        variant: variant.into(),
        mode,
    }
}

#[tokio::test]
async fn counters_are_reported_per_instance_under_the_patch() {
    let mut host = Host::new(Some(true));
    host.set("monitor", None).await;

    // The record starts with the instance, and carries a snapshot of it.
    let records = &host.manager.reports[GCONV_ID].records;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].instance, snapshot(monitor(), "override", Mode::Monitor));
    assert!(records[0].until.is_none());
    assert_eq!(records[0].counters(), counted(&[("binaries", 0)]));

    // The counters are read on every check.
    host.fake().counters.insert(monitor(), counted(&[("hits", 214)]));
    host.manager.check().await;
    let records = &host.manager.reports[GCONV_ID].records;
    assert_eq!(records[0].counters(), counted(&[("hits", 214), ("binaries", 0)]));

    // A promote is a new instance with its own counters. The monitor record ends and keeps
    // its last reading.
    host.fake()
        .counters
        .insert(enforce_override(), counted(&[("hits", 3), ("override", 3)]));
    host.set("enforce", None).await;
    let report = &host.manager.reports[GCONV_ID];
    assert_eq!(report.records.len(), 2);
    assert_eq!(report.records[0].instance.mode, Mode::Monitor);
    assert!(report.records[0].until.is_some());
    assert!(report.records[0].until.unwrap() >= report.records[0].since);
    assert_eq!(report.records[0].counters()["hits"], 214);
    assert_eq!(report.records[1].instance, snapshot(enforce_override(), "override", Mode::Enforce));
    assert!(report.records[1].until.is_none());
    assert_eq!(
        report.records[1].counters(),
        counted(&[("hits", 3), ("override", 3), ("binaries", 0)])
    );
    assert_eq!(
        report.totals(),
        [
            (Mode::Monitor, counted(&[("hits", 214), ("binaries", 0)])),
            (Mode::Enforce, counted(&[("hits", 3), ("override", 3), ("binaries", 0)])),
        ]
    );

    // A rollback loads an instance with the name the first one had: a new record, counted
    // from zero, and the monitor total is the sum of both.
    host.fake().counters.insert(monitor(), counted(&[("hits", 5)]));
    host.set("monitor", None).await;
    let report = &host.manager.reports[GCONV_ID];
    assert_eq!(report.records.len(), 3);
    assert!(report.records[1].until.is_some());
    assert_eq!(report.records[2].instance.name, monitor());
    assert!(report.records[2].until.is_none());
    assert_eq!(report.totals()[0], (Mode::Monitor, counted(&[("hits", 219), ("binaries", 0)])));
}

#[tokio::test]
async fn incidents_are_filed_under_the_patch_with_a_snapshot_of_their_instance() {
    let mut host = Host::new(Some(true));
    host.set("monitor", None).await;

    host.raise(vec![
        hit(&monitor(), "/usr/bin/iconv", 1),
        hit(&monitor(), "/usr/bin/php", 2),
        hit(&monitor(), "/usr/bin/iconv", 3),
        // Not an instance of a patch in the policy: dropped.
        hit("vp-cve-0000-0000-unknown-000000000000", "/usr/bin/other", 4),
    ]);
    host.manager.check().await;
    let report = &host.manager.reports[GCONV_ID];
    assert_eq!(report.incidents.len(), 3);
    let first = &report.incidents[0];
    // The mode comes from the snapshot, not from the event.
    assert_eq!(first.instance, snapshot(monitor(), "override", Mode::Monitor));
    assert_eq!(first.action, "post");
    assert_eq!(first.process.as_ref().unwrap().binary, "/usr/bin/iconv");
    assert_eq!(first.process.as_ref().unwrap().pid, Some(1));
    assert_eq!(first.detail["symbol"], "gconv");
    // Three hits by two binaries.
    assert_eq!(report.records[0].counters()["binaries"], 2);

    // After a promote, a late incident of the removed monitor instance still finds its record.
    host.set("enforce", None).await;
    host.raise(vec![
        hit(&monitor(), "/usr/bin/late", 5),
        hit(&enforce_override(), "/usr/bin/iconv", 6),
    ]);
    host.manager.check().await;
    let report = &host.manager.reports[GCONV_ID];
    assert_eq!(report.incidents.len(), 5);
    assert_eq!(report.incidents[3].instance.mode, Mode::Monitor);
    assert_eq!(report.incidents[4].instance, snapshot(enforce_override(), "override", Mode::Enforce));
    assert_eq!(report.records[0].counters()["binaries"], 3);
    assert_eq!(report.records[1].counters()["binaries"], 1);

    // The same name loaded again: an incident belongs to the instance that is loaded.
    host.set("monitor", None).await;
    host.raise(vec![hit(&monitor(), "/usr/bin/again", 7)]);
    host.manager.check().await;
    let report = &host.manager.reports[GCONV_ID];
    assert_eq!(report.records.len(), 3);
    assert_eq!(report.records[0].counters()["binaries"], 3);
    assert_eq!(report.records[2].counters()["binaries"], 1);
    // Across the two monitor records: iconv, php, late and again.
    assert_eq!(report.totals()[0].1["binaries"], 4);
}

#[tokio::test]
async fn only_the_most_recent_incidents_are_kept() {
    let mut host = Host::new(Some(true));
    host.set("monitor", None).await;
    host.raise((0..MAX_INCIDENTS as u32 + 50)
        .map(|pid| hit(&monitor(), "/usr/bin/iconv", pid))
        .collect());
    host.manager.check().await;

    let incidents = &host.manager.reports[GCONV_ID].incidents;
    assert_eq!(incidents.len(), MAX_INCIDENTS);
    let pid = |index: usize| incidents[index].process.as_ref().unwrap().pid.unwrap();
    assert_eq!((pid(0), pid(MAX_INCIDENTS - 1)), (50, MAX_INCIDENTS as u32 + 49));
}

#[tokio::test]
async fn an_unreachable_worker_changes_no_record() {
    let mut host = Host::new(Some(true));
    host.fake().counters.insert(monitor(), counted(&[("hits", 7)]));
    host.set("monitor", None).await;
    let before = host.manager.reports.clone();

    // Missing information: the record does not end, and its counters stay as last read.
    host.fake().health = Some(Health::Unreachable("the daemon is down".into()));
    host.fake().counters.clear();
    host.manager.check().await;
    assert_eq!(host.manager.reports, before);

    // A worker that cannot list is the same.
    host.fake().health = None;
    host.fake().list_fails = true;
    host.manager.check().await;
    assert_eq!(host.manager.reports, before);

    // An incident is not asked for: one the worker still sends is filed.
    host.file(vec![hit(&monitor(), "/usr/bin/iconv", 1)]);
    assert_eq!(host.manager.reports[GCONV_ID].incidents.len(), 1);
}

#[tokio::test]
async fn an_instance_that_is_loaded_again_starts_a_new_record() {
    let mut host = Host::new(Some(true));
    host.fake().counters.insert(enforce_override(), counted(&[("hits", 9)]));
    host.set("enforce", None).await;

    // The worker lost it, as when Tetragon restarts: it is installed again and counts from zero.
    host.fake().loaded.clear();
    host.fake().counters.clear();
    host.manager.check().await;
    let records = &host.manager.reports[GCONV_ID].records;
    assert_eq!(records.len(), 2);
    assert!(records[0].until.is_some());
    assert_eq!(records[0].counters()["hits"], 9);
    assert!(records[1].until.is_none());
    assert_eq!(records[1].counters(), counted(&[("binaries", 0)]));
}

#[tokio::test]
async fn an_instance_that_never_took_effect_leaves_no_record() {
    let mut host = Host::new(Some(true));
    host.set("monitor", None).await;

    // The enforce candidate is rejected on every check.
    host.fake().load_status = Some(InstanceStatus::Error("no such symbol".into()));
    host.set("enforce", None).await;
    for _ in 0..3 {
        host.manager.check().await;
    }
    assert_eq!(host.assignment().phase, Phase::SwitchFailed);
    let records = &host.manager.reports[GCONV_ID].records;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].instance.name, monitor());
    assert!(records[0].until.is_none());

    // A candidate that is still loading has no record until it is in effect.
    host.fake().load_status = Some(InstanceStatus::Loading);
    host.manager.check().await;
    assert_eq!(host.assignment().phase, Phase::Switching);
    assert_eq!(host.manager.reports[GCONV_ID].records.len(), 1);
    host.enable(&enforce_override());
    host.manager.check().await;
    let records = &host.manager.reports[GCONV_ID].records;
    assert_eq!(records.len(), 2);
    assert_eq!(records[1].instance.name, enforce_override());
}

#[tokio::test]
async fn a_patch_keeps_its_last_instance_records() {
    let mut host = Host::new(Some(true));
    for round in 0..MAX_RECORDS {
        host.set(if round % 2 == 0 { "monitor" } else { "enforce" }, None).await;
    }
    assert_eq!(host.manager.reports[GCONV_ID].records.len(), MAX_RECORDS);
    let first = host.manager.reports[GCONV_ID].records[1].clone();

    // One more instance: the oldest record goes.
    host.set("monitor", None).await;
    let records = &host.manager.reports[GCONV_ID].records;
    assert_eq!(records.len(), MAX_RECORDS);
    assert_eq!(records[0], first);
    let last = records.last().unwrap();
    assert_eq!(last.instance.name, monitor());
    assert!(last.until.is_none());
    assert_eq!(records.iter().filter(|record| record.until.is_none()).count(), 1);
}

#[tokio::test]
async fn a_patch_that_leaves_the_policy_loses_its_report() {
    let mut host = Host::new(Some(true));
    host.set("monitor", None).await;
    host.raise(vec![hit(&monitor(), "/usr/bin/iconv", 1)]);
    host.manager.check().await;
    assert_eq!(host.manager.reports.len(), 1);

    host.set_empty().await;
    assert!(host.manager.reports.is_empty());

    // Its removal can wait for the worker. The instance still leaves no report behind.
    host.set("monitor", None).await;
    host.fake().remove_fails = true;
    host.set_empty().await;
    assert_eq!(host.manager.retiring.len(), 1);
    host.manager.check().await;
    assert!(host.manager.reports.is_empty());

    // Selected again, the patch starts with a new record.
    host.fake().remove_fails = false;
    host.set("monitor", None).await;
    assert_eq!(host.manager.reports[GCONV_ID].records.len(), 1);
    assert!(host.manager.reports[GCONV_ID].incidents.is_empty());
}

#[tokio::test]
async fn the_report_gives_each_patch_its_counters_records_and_incidents() {
    let mut host = Host::new(Some(true));
    // No policy: nothing to report, and no patch to ask for.
    assert!(report(&host.manager, None).unwrap().patches.is_empty());
    assert!(report(&host.manager, Some(GCONV_ID)).is_none());

    host.fake().counters.insert(monitor(), counted(&[("hits", 214)]));
    host.fake()
        .counters
        .insert(enforce_override(), counted(&[("hits", 3), ("override", 3)]));
    host.set("monitor", None).await;
    host.raise(vec![hit(&monitor(), "/usr/bin/iconv", 1)]);
    host.set("enforce", None).await;
    host.raise(vec![hit(&enforce_override(), "/usr/bin/php", 2)]);
    host.manager.check().await;

    let all = report(&host.manager, None).unwrap();
    let [patch] = all.patches.as_slice() else {
        panic!("expected one patch: {all:?}")
    };
    assert_eq!((patch.package.as_str(), patch.patch.as_str()), (GCONV, GCONV_PATCH));

    // The counters per mode.
    let totals: Vec<(&str, &Counters)> =
        patch.totals.iter().map(|total| (total.mode.as_str(), &total.counters)).collect();
    assert_eq!(
        totals,
        [
            ("monitor", &counted(&[("hits", 214), ("binaries", 1)])),
            ("enforce", &counted(&[("hits", 3), ("override", 3), ("binaries", 1)])),
        ]
    );

    // One record per instance, oldest first.
    assert_eq!(patch.instances.len(), 2);
    let (old, new) = (&patch.instances[0], &patch.instances[1]);
    let instance = old.instance.as_ref().unwrap();
    assert_eq!(instance.name, monitor());
    assert_eq!(instance.mode, "monitor");
    assert_eq!(instance.variant, "override");
    assert_eq!(instance.package_version, "2.0.0");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let until = old.until_unix.unwrap();
    assert!(old.since_unix <= until && until <= now && now - old.since_unix < 60);
    assert_eq!(old.counters, counted(&[("hits", 214), ("binaries", 1)]));
    assert_eq!(new.instance.as_ref().unwrap().name, enforce_override());
    assert_eq!(new.until_unix, None);

    // The incidents, newest first, each with its snapshot.
    assert_eq!(patch.incidents.len(), 2);
    let newest = &patch.incidents[0];
    assert_eq!(newest.instance.as_ref().unwrap().mode, "enforce");
    assert_eq!(newest.action, "post");
    let process = newest.process.as_ref().unwrap();
    assert_eq!((process.pid, process.uid, process.binary.as_str()), (Some(2), Some(1000), "/usr/bin/php"));
    assert!(newest.parent.is_none());
    assert_eq!(newest.detail["symbol"], "gconv");
    assert!(newest.time_unix_ms / 1000 <= now && now - newest.time_unix_ms / 1000 < 60);
    assert_eq!(patch.incidents[1].instance.as_ref().unwrap().mode, "monitor");

    // One patch by its ID. A patch that is not in the policy has no report.
    assert_eq!(report(&host.manager, Some(GCONV_ID)).unwrap(), all);
    assert!(report(&host.manager, Some("CVE-2024-2961/another-patch")).is_none());

    // A patch whose instance never took effect is listed, with nothing in it.
    let mut unfit = Host::new(Some(true));
    unfit.fake().load_error = Some("rejected".into());
    unfit.set("monitor", None).await;
    let listed = report(&unfit.manager, None).unwrap();
    assert_eq!(listed.patches.len(), 1);
    let empty = &listed.patches[0];
    assert!(empty.totals.is_empty() && empty.instances.is_empty() && empty.incidents.is_empty());
}

fn ask(run: Option<u64>, after: Option<u64>, patch: Option<&str>) -> GetIncidentsRequest {
    GetIncidentsRequest {
        run,
        after,
        patch: patch.map(str::to_owned),
    }
}

#[tokio::test]
async fn an_incident_is_completed_with_run_sequence_patch_and_worker() {
    let mut host = Host::new(Some(true));
    host.set("monitor", None).await;
    host.file(vec![
        hit(&monitor(), "/usr/bin/iconv", 1),
        // An unknown instance: dropped, and it takes no sequence number.
        hit("vp-cve-0000-0000-unknown-000000000000", "/usr/bin/other", 2),
        hit(&monitor(), "/usr/bin/php", 3),
    ]);

    let incidents = &host.manager.reports[GCONV_ID].incidents;
    assert_eq!(incidents.len(), 2);
    let (first, second) = (&incidents[0], &incidents[1]);
    assert_eq!((first.sequence, second.sequence), (1, 2));
    assert_eq!(first.run, host.manager.run);
    assert!(first.run > 1_600_000_000_000, "the run is a time in milliseconds: {}", first.run);
    assert_eq!(first.patch, GCONV_ID);
    assert_eq!(first.worker, WorkerKind::Tetragon);
    assert_eq!(first.instance, snapshot(monitor(), "override", Mode::Monitor));
    assert_eq!(second.process.as_ref().unwrap().pid, Some(3));

    // The ring holds the same incidents, complete, in sequence order.
    assert_eq!(host.manager.ring.latest(), 2);
    let batch = host.manager.ring.after(0, None);
    assert_eq!(batch.incidents, [first, second]);
    assert_eq!((batch.lost, batch.next), (0, 2));

    // The sequence goes on across instances and patches of the run.
    host.set("enforce", None).await;
    host.file(vec![hit(&enforce_override(), "/usr/bin/iconv", 4)]);
    let last = host.manager.reports[GCONV_ID].incidents.back().unwrap();
    assert_eq!(last.sequence, 3);
    assert_eq!(last.instance.mode, Mode::Enforce);
}

#[tokio::test]
async fn an_incident_that_comes_before_the_check_starts_the_record() {
    let mut host = Host::new(Some(true));
    // The instance is loaded and no check has seen it in effect yet.
    host.fake().load_status = Some(InstanceStatus::Loading);
    host.set("monitor", None).await;
    assert_eq!(host.assignment().phase, Phase::Switching);
    assert!(host.manager.reports.get(GCONV_ID).is_none_or(|report| report.records.is_empty()));

    // It raises an incident: the patch is found among the instances the patch manager holds.
    host.file(vec![hit(&monitor(), "/usr/bin/iconv", 1)]);
    let report = &host.manager.reports[GCONV_ID];
    assert_eq!(report.records.len(), 1);
    assert_eq!(report.records[0].instance, snapshot(monitor(), "override", Mode::Monitor));
    assert_eq!(report.incidents.len(), 1);
    let since = report.records[0].since;

    // The check then reads the counters into the same record.
    host.enable(&monitor());
    host.fake().counters.insert(monitor(), counted(&[("hits", 1)]));
    host.manager.check().await;
    let records = &host.manager.reports[GCONV_ID].records;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].since, since);
    assert_eq!(records[0].counters(), counted(&[("hits", 1), ("binaries", 1)]));

    // An instance awaiting removal is still held: its incident is filed too.
    host.fake().load_status = None;
    host.fake().remove_fails = true;
    host.set("enforce", None).await;
    assert_eq!(host.manager.retiring.len(), 1);
    host.file(vec![hit(&monitor(), "/usr/bin/php", 2)]);
    assert_eq!(host.manager.reports[GCONV_ID].incidents.len(), 2);
}

#[tokio::test]
async fn the_ring_is_read_from_the_sequence_the_consumer_last_saw() {
    let mut host = Host::new(Some(true));
    let run = host.manager.run;
    // Nothing yet.
    let empty = read_ring(&host.manager, &ask(None, None, None));
    assert_eq!((empty.run, empty.incidents.len(), empty.lost, empty.next), (run, 0, 0, 0));

    host.set("monitor", None).await;
    host.file((1..=3).map(|pid| hit(&monitor(), "/usr/bin/iconv", pid)).collect());
    let sequences = |host: &Host, request: &GetIncidentsRequest| -> Vec<u64> {
        let batch = read_ring(&host.manager, request);
        assert_eq!((batch.run, batch.lost, batch.next), (run, 0, 3));
        batch.incidents.iter().map(|incident| incident.sequence).collect()
    };
    // A first call: everything, oldest first.
    assert_eq!(sequences(&host, &ask(None, None, None)), [1, 2, 3]);
    // From where the consumer is.
    assert_eq!(sequences(&host, &ask(Some(run), Some(1), None)), [2, 3]);
    assert_eq!(sequences(&host, &ask(None, Some(2), None)), [3]);
    assert!(sequences(&host, &ask(Some(run), Some(3), None)).is_empty());
    // From another run of the agent, the sequence means nothing: everything.
    assert_eq!(sequences(&host, &ask(Some(run - 1), Some(2), None)), [1, 2, 3]);
    assert_eq!(sequences(&host, &ask(None, Some(900), None)), [1, 2, 3]);
    // One patch only. Another patch has none, and the consumer still moves on.
    assert_eq!(sequences(&host, &ask(Some(run), Some(1), Some(GCONV_ID))), [2, 3]);
    assert!(sequences(&host, &ask(None, None, Some("CVE-2024-0582/block-pbuf-ring"))).is_empty());

    // Each incident is complete.
    let batch = read_ring(&host.manager, &ask(None, Some(2), None));
    let incident = &batch.incidents[0];
    assert_eq!((incident.run, incident.sequence), (run, 3));
    assert_eq!((incident.package.as_str(), incident.patch.as_str()), (GCONV, GCONV_PATCH));
    assert_eq!(incident.worker, "tetragon");
    assert_eq!(incident.instance.as_ref().unwrap().name, monitor());
    assert_eq!(incident.instance.as_ref().unwrap().mode, "monitor");
    assert_eq!(incident.action, "post");
    assert_eq!(incident.process.as_ref().unwrap().pid, Some(3));

    // The ring outlives the policy; the report of the patch does not.
    host.set_empty().await;
    assert!(host.manager.reports.is_empty());
    assert_eq!(sequences(&host, &ask(None, None, None)), [1, 2, 3]);
}

#[tokio::test]
async fn a_consumer_that_falls_behind_the_ring_is_told_what_it_lost() {
    let mut host = Host::new(Some(true));
    host.set("monitor", None).await;
    // Ten more incidents than the ring holds, sent as fast as the channel takes them.
    let total = RING as u32 + 10;
    for first in (1..=total).step_by(1000) {
        let last = (first + 999).min(total);
        host.file((first..=last).map(|pid| hit(&monitor(), "/usr/bin/iconv", pid)).collect());
    }
    assert_eq!(host.manager.incidents_dropped(WorkerKind::Tetragon), 0);
    assert_eq!(host.manager.ring.latest(), total as u64);
    // The report keeps its own last incidents.
    assert_eq!(host.manager.reports[GCONV_ID].incidents.len(), MAX_INCIDENTS);

    // A consumer that saw nothing: the ten oldest are gone, and a reading is limited.
    let first = read_ring(&host.manager, &ask(None, None, None));
    assert_eq!(first.lost, 10);
    assert_eq!(first.incidents.len(), BATCH);
    assert_eq!(first.incidents[0].sequence, 11);
    assert_eq!(first.next, 10 + BATCH as u64);

    // It asks again from where it is until it has everything the ring holds.
    let run = first.run;
    let (mut read, mut after) = (first.incidents.len(), first.next);
    loop {
        let batch = read_ring(&host.manager, &ask(Some(run), Some(after), None));
        assert_eq!(batch.lost, 0);
        if batch.incidents.is_empty() {
            break;
        }
        assert_eq!(batch.incidents[0].sequence, after + 1);
        read += batch.incidents.len();
        after = batch.next;
    }
    assert_eq!((read, after), (RING, total as u64));

    // A consumer that stopped at sequence 5 lost 6 to 10.
    assert_eq!(read_ring(&host.manager, &ask(Some(run), Some(5), None)).lost, 5);
    assert_eq!(read_ring(&host.manager, &ask(Some(run), Some(10), None)).lost, 0);
}

#[tokio::test]
async fn an_incident_that_finds_the_channel_full_is_dropped_and_counted() {
    let mut host = Host::new(Some(true));
    host.set("monitor", None).await;
    assert_eq!(worker_status(&host.manager).workers[0].incidents_dropped, 0);

    // Nobody reads the channel: it fills, and sending still does not wait.
    let sent = INCIDENT_CHANNEL as u32 + 5;
    host.raise((1..=sent).map(|pid| hit(&monitor(), "/usr/bin/iconv", pid)).collect());
    assert_eq!(host.manager.incidents_dropped(WorkerKind::Tetragon), 5);
    assert_eq!(worker_status(&host.manager).workers[0].incidents_dropped, 5);

    // What the channel held is filed.
    host.manager.file_waiting();
    assert_eq!(host.manager.ring.latest(), INCIDENT_CHANNEL as u64);
}

/// The VP thread's loop with the gRPC socket: incidents are filed as they arrive, read with
/// GetIncidents and streamed live with WatchIncidents.
#[tokio::test]
async fn incidents_are_read_and_streamed_live_over_grpc() {
    let mut host = Host::new(Some(true));
    host.set("monitor", None).await;
    let Host { manager, fake, .. } = host;
    let sender = fake.lock().unwrap().sender.clone().unwrap();
    let run = manager.run;
    let socket = common::temp_dir("grpc").join("vp.grpc.sock");
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let serving = tokio::spawn(darust::vp::serve(manager, socket.clone(), stopped));

    let address = format!("unix://{}", socket.display());
    let mut client = None;
    for _ in 0..500 {
        if let Ok(connected) = VpControlClient::connect(address.clone()).await {
            client = Some(connected);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let mut client = client.expect("the gRPC socket did not come up");
    let wait = std::time::Duration::from_secs(5);

    // A live stream that is open before anything happened.
    let mut live = client.watch_incidents(ask(None, None, None)).await.unwrap().into_inner();

    // The worker pushes an incident: nobody asks for it, and it reaches the stream.
    sender.send(hit(&monitor(), "/usr/bin/iconv", 1));
    let batch = tokio::time::timeout(wait, live.message()).await.unwrap().unwrap().unwrap();
    assert_eq!((batch.run, batch.lost, batch.next), (run, 0, 1));
    let [incident] = batch.incidents.as_slice() else {
        panic!("expected one incident: {batch:?}")
    };
    assert_eq!(incident.sequence, 1);
    assert_eq!((incident.package.as_str(), incident.patch.as_str()), (GCONV, GCONV_PATCH));
    assert_eq!(incident.worker, "tetragon");
    assert_eq!(incident.instance.as_ref().unwrap().mode, "monitor");
    assert_eq!(incident.process.as_ref().unwrap().binary, "/usr/bin/iconv");

    // Each new incident follows on the same stream, in sequence order.
    let mut streamed = Vec::new();
    for pid in 2..=4 {
        sender.send(hit(&monitor(), "/usr/bin/php", pid));
        while streamed.len() < pid as usize - 1 {
            let batch = tokio::time::timeout(wait, live.message()).await.unwrap().unwrap().unwrap();
            streamed.extend(batch.incidents.iter().map(|incident| incident.sequence));
        }
    }
    assert_eq!(streamed, [2, 3, 4]);

    // The same incidents are read with a plain call, from any sequence.
    let read = client.get_incidents(ask(Some(run), Some(2), None)).await.unwrap().into_inner();
    let sequences: Vec<u64> = read.incidents.iter().map(|incident| incident.sequence).collect();
    assert_eq!((sequences, read.lost, read.next), (vec![3, 4], 0, 4));

    // A stream that starts from a sequence first gives what is kept after it, then goes live.
    let mut resumed =
        client.watch_incidents(ask(Some(run), Some(3), None)).await.unwrap().into_inner();
    let batch = tokio::time::timeout(wait, resumed.message()).await.unwrap().unwrap().unwrap();
    assert_eq!(batch.incidents.iter().map(|i| i.sequence).collect::<Vec<_>>(), [4]);
    sender.send(hit(&monitor(), "/usr/bin/iconv", 5));
    let batch = tokio::time::timeout(wait, resumed.message()).await.unwrap().unwrap().unwrap();
    assert_eq!(batch.incidents.iter().map(|i| i.sequence).collect::<Vec<_>>(), [5]);
    // A stream of another patch stays silent.
    let mut other = client
        .watch_incidents(ask(None, None, Some("CVE-2024-0582/block-pbuf-ring")))
        .await
        .unwrap()
        .into_inner();
    let quiet = std::time::Duration::from_millis(200);
    assert!(tokio::time::timeout(quiet, other.message()).await.is_err());

    // The report shows the same incidents under their patch.
    let report = client
        .get_report(darust::grpc::api::GetReportRequest { patch: None })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(report.patches[0].incidents.len(), 5);
    assert_eq!(report.patches[0].incidents[0].sequence, 5);

    // The agent stops: the streams end.
    stop.send(()).unwrap();
    tokio::time::timeout(wait, serving).await.unwrap().unwrap();
    // The first stream still has incident 5 to give, and then it ends.
    let mut last = Vec::new();
    while let Ok(Some(batch)) = tokio::time::timeout(wait, live.message()).await.unwrap() {
        last.extend(batch.incidents.iter().map(|i| i.sequence));
    }
    assert_eq!(last, [5]);
}

/// An Ubuntu 24.04 machine: x86_64, kernel 6.17, like Debian.
fn ubuntu() -> Machine {
    Machine::from_os_release(
        "6.17.0-1033-oem".into(),
        "x86_64".into(),
        "ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\n",
    )
}

/// Write the gconv package with these `when` maps on its two variants, `override` then `kill`.
fn write_when(host: &Host, first: &str, second: &str) {
    let manifest = GCONV_MANIFEST
        .replace("when: {tetragon.uprobe_regs_change: true}", &format!("when: {first}"))
        .replace(
            "      - name: kill\n        worker: tetragon\n",
            &format!("      - name: kill\n        worker: tetragon\n        when: {second}\n"),
        );
    assert!(manifest.contains(first) && manifest.contains(second));
    common::write_package(&host.vp_dir, GCONV, &manifest, GCONV_FILES);
}

#[tokio::test]
async fn the_first_variant_whose_host_facts_hold_is_selected() {
    let mut host = Host::new(Some(true));
    host.manager.read_host_with(|| Ok(ubuntu()));
    write_when(
        &host,
        "{host.arch: [x86_64, aarch64], host.distro: [rhel, fedora], host.distro_version: \">=8\"}",
        "{host.arch: x86_64, host.distro: debian, host.kernel: \">=5.15\"}",
    );
    host.set("enforce", None).await;
    assert_eq!(host.state(), (Phase::Stable, Reason::Install, Some(("kill", KILL))));

    // The package now prefers this host: the next check selects the earlier variant.
    write_when(
        &host,
        "{host.distro: ubuntu, host.distro_version: \">=22.04 <26\"}",
        "{host.distro: debian}",
    );
    host.manager.check().await;
    assert_eq!(host.state(), (Phase::Stable, Reason::Reselect, Some(("override", OVERRIDE))));
    assert_eq!(host.loaded(), [enforce_override()]);

    // The worker was asked about none of it.
    assert!(host.fake().asked.is_empty(), "{:?}", host.fake().asked);
}

#[tokio::test]
async fn a_patch_whose_variants_are_for_other_hosts_is_not_applicable() {
    let mut host = Host::new(Some(true));
    host.manager.read_host_with(|| Ok(ubuntu()));
    write_when(&host, "{host.arch: aarch64}", "{host.kernel: \"<5.15\"}");
    host.set("enforce", None).await;
    assert_eq!(host.state(), (Phase::NotApplicable, Reason::Install, None));
    assert!(host.loaded().is_empty());

    // A variant named by the policy must fit as well.
    host.set("enforce", Some("kill")).await;
    assert_eq!(host.assignment().phase, Phase::NotApplicable);

    // An instance that no longer fits its host is removed: here, after a kernel upgrade.
    write_when(&host, "{host.arch: aarch64}", "{host.kernel: \"<6.18\"}");
    host.manager.check().await;
    assert_eq!(host.loaded(), [enforce_kill()]);
    host.manager.read_host_with(|| {
        Ok(Machine {
            kernel: "6.18.2-generic".into(),
            ..ubuntu()
        })
    });
    host.manager.check().await;
    assert_eq!(host.assignment().phase, Phase::NotApplicable);
    assert!(host.loaded().is_empty());
}

#[tokio::test]
async fn a_host_that_cannot_be_read_leaves_the_patch_unresolved() {
    let mut host = Host::new(Some(true));
    host.manager.read_host_with(|| Ok(ubuntu()));
    write_when(&host, "{host.distro: rhel}", "{host.distro: debian}");
    host.set("enforce", None).await;
    assert_eq!(host.loaded(), [enforce_kill()]);

    // Missing information removes nothing.
    host.manager
        .read_host_with(|| anyhow::bail!("read /etc/os-release: No such file or directory"));
    host.manager.check().await;
    let assignment = host.assignment();
    assert_eq!(assignment.phase, Phase::Unresolved);
    assert_eq!(
        assignment.error.as_deref(),
        Some("the host facts cannot be read: read /etc/os-release: No such file or directory")
    );
    assert_eq!(assignment.active.as_ref().unwrap().name, enforce_kill());
    assert_eq!(host.loaded(), [enforce_kill()]);

    // It recovers on the check that reads the host again.
    host.manager.read_host_with(|| Ok(ubuntu()));
    host.manager.check().await;
    assert_eq!(host.assignment().phase, Phase::Stable);
    assert_eq!(host.assignment().error, None);

    // A variant without host facts does not need the host.
    host.manager.read_host_with(|| anyhow::bail!("no host"));
    common::write_package(&host.vp_dir, GCONV, GCONV_MANIFEST, GCONV_FILES);
    host.manager.check().await;
    assert_eq!(host.state(), (Phase::Stable, Reason::Reselect, Some(("override", OVERRIDE))));
}

#[tokio::test]
async fn a_host_fact_that_does_not_hold_is_a_no_whatever_the_worker() {
    let mut host = Host::new(Some(true));
    host.manager.read_host_with(|| Ok(ubuntu()));
    host.fake().health = Some(Health::Unreachable("the daemon is down".into()));

    // Neither variant is for this host: that is known without the worker.
    write_when(&host, "{host.arch: aarch64}", "{host.distro: rhel}");
    host.set("enforce", None).await;
    assert_eq!(host.assignment().phase, Phase::NotApplicable);

    // The second one is: now the worker is what is missing.
    write_when(&host, "{host.arch: aarch64}", "{host.distro: debian}");
    host.manager.check().await;
    let assignment = host.assignment();
    assert_eq!(assignment.phase, Phase::Unresolved);
    assert_eq!(
        assignment.error.as_deref(),
        Some("the tetragon worker cannot be reached: the daemon is down")
    );
    assert!(host.fake().asked.is_empty());

    host.fake().health = None;
    host.manager.check().await;
    assert_eq!(host.state(), (Phase::Stable, Reason::Install, Some(("kill", KILL))));
}

#[tokio::test]
async fn the_worker_is_asked_only_for_its_own_facts() {
    let mut host = Host::new(Some(false));
    host.manager.read_host_with(|| Ok(ubuntu()));
    write_when(
        &host,
        "{host.arch: x86_64, tetragon.uprobe_regs_change: true, host.distro: debian}",
        "{host.kernel: \">=6\"}",
    );
    host.set("enforce", None).await;
    // The host facts of the first variant hold and its Tetragon fact does not.
    assert_eq!(host.state(), (Phase::Stable, Reason::Install, Some(("kill", KILL))));
    let asked = host.fake().asked.clone();
    assert!(!asked.is_empty());
    assert!(
        asked.iter().all(|facts| facts == &["tetragon.uprobe_regs_change"]),
        "{asked:?}"
    );

    // When a host fact does not hold, the worker is not asked at all.
    host.fake().asked.clear();
    write_when(
        &host,
        "{host.arch: aarch64, tetragon.uprobe_regs_change: true}",
        "{host.kernel: \">=6\"}",
    );
    host.manager.check().await;
    assert!(host.fake().asked.is_empty(), "{:?}", host.fake().asked);
}

#[tokio::test]
async fn get_status_returns_the_host_as_last_read() {
    let mut host = Host::new(Some(true));
    host.manager.read_host_with(|| Ok(ubuntu()));
    // Not read before the first check.
    assert!(host.manager.host().is_none());
    assert_eq!(worker_status(&host.manager).host, None);

    host.manager.check().await;
    let status = worker_status(&host.manager).host.unwrap();
    assert_eq!(status.kernel, "6.17.0-1033-oem");
    assert_eq!(status.arch, "x86_64");
    assert_eq!(status.distro, ["ubuntu", "debian"]);
    assert_eq!(status.distro_version.as_deref(), Some("24.04"));
    assert_eq!(status.error, None);

    host.manager.read_host_with(|| anyhow::bail!("uname: Operation not permitted"));
    host.manager.check().await;
    let status = worker_status(&host.manager).host.unwrap();
    assert_eq!(status.error.as_deref(), Some("uname: Operation not permitted"));
    assert!(status.kernel.is_empty() && status.distro.is_empty());
}
