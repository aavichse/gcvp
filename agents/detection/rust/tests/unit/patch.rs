use super::*;
use std::collections::HashSet;
use std::fs;

#[derive(Default)]
struct TestHandler {
    initialized: bool,
    fail_init: bool,
    fail_health_once: bool,
    inventory: Inventory,
    fail_remove_once: bool,
}

#[tonic::async_trait]
impl PatchHandler for TestHandler {
    fn worker(&self) -> HandlerId {
        TETRAGON
    }

    async fn init(&mut self) -> Result<()> {
        assert!(!self.initialized);
        if self.fail_init {
            anyhow::bail!("initialization failed");
        }
        self.initialized = true;
        Ok(())
    }

    async fn check_health(&mut self) -> Result<()> {
        if std::mem::take(&mut self.fail_health_once) {
            anyhow::bail!("worker offline");
        }
        Ok(())
    }

    fn resolve_handle(&self, spec: &PatchSpec) -> String {
        assert!(self.initialized);
        spec.fingerprint.clone()
    }

    async fn apply(&mut self, _: &PatchSpec, handle: &str) -> Result<()> {
        assert!(self
            .inventory
            .insert(
                handle.into(),
                Observation {
                    status: PatchInstanceStatus::Enabled,
                    worker_internal_id: Some(handle.into()),
                    error: None,
                    extended_info: Map::new(),
                }
            )
            .is_none());
        Ok(())
    }

    async fn remove(&mut self, handle: &str) -> Result<()> {
        if std::mem::take(&mut self.fail_remove_once) {
            anyhow::bail!("worker busy");
        }
        assert!(self.inventory.remove(handle).is_some());
        Ok(())
    }

    async fn inventory(&mut self) -> Result<Inventory> {
        Ok(self.inventory.clone())
    }
}

#[test]
fn built_in_handlers_match_their_slots() {
    for (slot, id) in HandlerId::ALL.into_iter().enumerate() {
        assert_eq!(id as usize, slot);
        match id.create(Path::new("/unused")) {
            Some(handler) => assert_eq!(handler.worker(), id),
            None => assert!(id == EBPF && !cfg!(feature = "native-ebpf")),
        }
    }
}

#[cfg(feature = "native-ebpf")]
#[tokio::test]
async fn handler_slots_are_independent_of_registration_order() {
    let mut manager = PatchManager::default();
    manager
        .register(Box::<TestHandler>::default())
        .await
        .unwrap();
    assert!(manager.handlers[EBPF].is_none());
    assert_eq!(
        manager.handlers[TETRAGON]
            .as_ref()
            .unwrap()
            .handler
            .worker(),
        TETRAGON
    );
    manager
        .register(Box::<crate::ebpf::EbpfHandler>::default())
        .await
        .unwrap();
    let replacement = TestHandler {
        fail_init: true,
        ..Default::default()
    };
    assert!(manager.register(Box::new(replacement)).await.is_err());
    for id in HandlerId::ALL {
        assert_eq!(manager.handlers[id].as_ref().unwrap().handler.worker(), id);
        assert_eq!(
            manager.handler_health()[id.name()].state,
            HandlerState::Healthy
        );
        assert_eq!(serde_json::json!(id), id.name());
    }
}

#[tokio::test]
async fn failed_init_aborts_registration() {
    let handler = TestHandler {
        fail_init: true,
        ..Default::default()
    };
    let mut manager = PatchManager::default();
    let error = manager.register(Box::new(handler)).await.unwrap_err();
    assert_eq!(error.to_string(), "initialization failed");
    assert!(manager.handlers[TETRAGON].is_none());
    let health = serde_json::json!(manager.handler_health());
    assert_eq!(health["tetragon"]["status"], "init_failed");
    assert_eq!(health["tetragon"]["error"], format!("{error:#}"));
}

#[tokio::test]
async fn idle_handler_health_recovers_without_assignment() {
    let mut manager = PatchManager::default();
    let (_sender, updates) = watch::channel(VpPolicy::default());
    assert!(manager.handler_health().is_empty());
    manager
        .register(Box::new(TestHandler {
            fail_health_once: true,
            ..Default::default()
        }))
        .await
        .unwrap();
    assert_eq!(
        manager.handler_health()["tetragon"].state,
        HandlerState::Healthy
    );
    manager.poll(&updates).await;
    assert_eq!(
        manager.handler_health()["tetragon"].state,
        HandlerState::Unhealthy {
            error: "worker offline".into()
        }
    );
    manager.poll(&updates).await;
    assert_eq!(
        manager.handler_health()["tetragon"].state,
        HandlerState::Healthy
    );
}

#[tokio::test]
async fn reconcile_package_assignments() {
    let root = tempfile::tempdir().unwrap();
    let a = "CVE-2024-1111";
    let b = "CVE-2024-2222";
    let c = "CVE-2024-3333";
    for id in [a, b, c] {
        let dir = root.path().join(id);
        fs::create_dir(&dir).unwrap();
        fs::write(
            dir.join("manifest.yaml"),
            format!(
                "apiVersion: vp/v1alpha1
kind: PatchPackage
metadata: {{id: {id}, version: '1'}}
variants:
  - {{name: demo, worker: tetragon, artifact: rule.yaml}}
"
            ),
        )
        .unwrap();
        fs::write(dir.join("rule.yaml"), "original").unwrap();
    }

    let mut manager = PatchManager::default();
    let mut handler = TestHandler::default();
    handler.fail_remove_once = true;
    manager.register(Box::new(handler)).await.unwrap();
    let (sender, mut updates) = watch::channel(VpPolicy::default());
    for ids in [vec![a, b], vec![b, c, c], vec![], vec![a]] {
        sender.send_replace(VpPolicy {
            packages: ids.iter().map(|id| id.to_string()).collect(),
            ..Default::default()
        });
        manager.process(root.path(), &mut updates).await;
        let expected: HashSet<_> = ids.into_iter().collect();
        if expected.contains(c) {
            let pending = manager
                .instances
                .values()
                .find(|i| i.spec.package_id == a)
                .unwrap();
            assert_eq!(pending.removal_error.as_deref(), Some("worker busy"));
            manager.poll(&updates).await;
        }
        assert_eq!(manager.instances.len(), expected.len());
        for instance in manager.instances.values() {
            assert!(expected.contains(instance.spec.package_id.as_str()));
            assert_eq!(
                instance.report.as_ref().unwrap().observation.status,
                PatchInstanceStatus::Enabled
            );
        }
    }

    // The same patch can have multiple revisions, each with its own status and UUID.
    let original = manager.dump_packages()["packages"][0].clone();
    assert_eq!(original["patch_id"], "CVE-2024-1111-demo");
    manager.process(root.path(), &mut updates).await;
    assert_eq!(manager.dump_packages()["packages"][0], original);
    fs::write(root.path().join(a).join("rule.yaml"), "updated").unwrap();
    manager.process(root.path(), &mut updates).await;
    let selected = manager.dump_packages()["packages"][0].clone();
    assert_eq!(selected["patch_id"], original["patch_id"]);
    assert_ne!(selected["instance_id"], original["instance_id"]);
    let tracked = manager.dump_patches();
    let instances = tracked["patches"].as_array().unwrap();
    assert_eq!(instances.len(), 2);
    for revision in [original, selected] {
        assert!(instances
            .iter()
            .any(|item| item["instance_id"] == revision["instance_id"]
                && item["patch_id"] == revision["patch_id"]
                && item["report"]["status"] == "enabled"));
    }

    // Replacing a worker policy with the same name must revoke deletion rights.
    let mut replacement = TestHandler::default();
    let handle = manager.instances.values().next().unwrap().handle.clone();
    replacement.inventory.insert(
        handle,
        Observation {
            status: PatchInstanceStatus::Enabled,
            worker_internal_id: Some("replacement".into()),
            error: None,
            extended_info: Map::new(),
        },
    );
    manager.register(Box::new(replacement)).await.unwrap();
    sender.send_replace(VpPolicy::default());
    manager.process(root.path(), &mut updates).await;
    assert_eq!(manager.instances.len(), 1);
    let remaining = manager.instances.values().next().unwrap();
    assert!(!remaining.owned);
    assert!(remaining
        .removal_error
        .as_deref()
        .unwrap()
        .contains("ownership"));
}

#[tokio::test]
async fn tetragon_examples_default_to_nonblocking_probes() {
    let root = Path::new("../cve-examples");
    let mut manager = PatchManager::default();
    manager
        .register(Box::<TestHandler>::default())
        .await
        .unwrap();
    for (id, probe, variant) in [
        ("CVE-2024-0582", "kprobes", "observe-pbuf-ring"),
        ("CVE-2024-2961", "uprobes", "observe-gconv"),
    ] {
        for requested in [None, Some(Mode::Monitor)] {
            let spec = manager
                .select(root, id, requested, &mut SelectionContext::default())
                .await
                .unwrap();
            assert_eq!(spec.mode, Some(Mode::Monitor));
            assert_eq!(spec.variant, variant);
            let yaml: serde_yaml_ng::Value = serde_yaml_ng::from_slice(&spec.artifact).unwrap();
            assert_eq!(
                yaml["spec"][probe][0]["selectors"][0]["matchActions"][0]["action"],
                "Post"
            );
        }
    }
    let spec = manager
        .select(
            root,
            "CVE-2024-0582",
            Some(Mode::Enforce),
            &mut SelectionContext::default(),
        )
        .await
        .unwrap();
    assert_eq!(spec.variant, "deny-pbuf-ring");
    assert_eq!(spec.mode, Some(Mode::Enforce));
}
