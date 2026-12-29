//! The set-policy flow in the patch manager: assignments, variant resolution and phases,
//! against a fake worker.

mod common;

use common::{GCONV, GCONV_FILES, GCONV_MANIFEST, GCONV_PATCH};
use darust::assignment::{Assignment, Phase, Reason};
use darust::grpc::policy_status;
use darust::manager::{instance_name, PatchManager};
use darust::assignment::Instance;
use darust::patch::{FactValue, When, WorkerKind};
use darust::policy::{parse, Mode, Policy};
use darust::grpc::status as worker_status;
use darust::worker::{Health, InstanceState, InstanceStatus, Worker, WorkerHealth};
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
}

struct FakeWorker(Arc<Mutex<Fake>>);

#[tonic::async_trait]
impl Worker for FakeWorker {
    fn kind(&self) -> WorkerKind {
        WorkerKind::Tetragon
    }

    async fn holds(&mut self, facts: &When) -> anyhow::Result<bool> {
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
                };
                (name.clone(), state)
            })
            .collect())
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

    let before = (host.fake().health_calls, host.fake().list_calls, host.calls().len());
    host.fake().health = Some(Health::Unreachable("the daemon is down".into()));
    host.set("enforce", None).await;

    // Asked once for its health, and for nothing else: no listing, no load, no removal.
    let after = (host.fake().health_calls, host.fake().list_calls, host.calls().len());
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
