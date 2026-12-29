//! The package, patch and variant types match the manifest in the design document.

mod common;

use darust::assignment::{Assignment, Instance, Phase, Reason};
use darust::manager::PatchManager;
use darust::package::Package;
use darust::patch::{FactValue, Variant, VariantArtifacts, When, WorkerKind};
use serde_json::Value;
use std::path::PathBuf;
use darust::policy::{Mode, PatchSelection};

/// The manifest of section 1.2 of docs/design.md, written as JSON.
const MANIFEST: &str = r#"{
    "apiVersion": "vp/v2",
    "kind": "Package",
    "id": "CVE-2024-2961",
    "version": "2.0.0",
    "summary": "glibc iconv ISO-2022-CN-EXT overflow",
    "patches": [
        {
            "name": "block-gconv-module",
            "summary": "Fail calls into the ISO-2022-CN-EXT conversion module",
            "impact": "Conversions to ISO-2022-CN-EXT stop working",
            "artifacts": { "monitor": "artifacts/observe-gconv.yaml" },
            "variants": [
                {
                    "name": "override",
                    "worker": "tetragon",
                    "when": { "tetragon.uprobe_regs_change": true },
                    "artifacts": { "enforce": "artifacts/override-gconv.yaml" }
                },
                {
                    "name": "kill",
                    "worker": "tetragon",
                    "artifacts": { "enforce": "artifacts/deny-gconv.yaml" }
                }
            ]
        }
    ]
}"#;

#[test]
fn the_design_manifest_fits_the_types() {
    let package: Package = serde_json::from_str(MANIFEST).unwrap();
    assert_eq!(package.api_version, "vp/v2");
    assert_eq!(package.kind, "Package");
    assert_eq!(package.id, "CVE-2024-2961");
    assert_eq!(package.version, "2.0.0");
    assert!(
        package.assignments.is_empty(),
        "a package read from its manifest has no assignment yet"
    );

    let [patch] = package.patches.as_slice() else {
        panic!("expected one patch")
    };
    assert_eq!(patch.name, "block-gconv-module");
    assert_eq!(
        patch.artifacts.monitor.as_deref(),
        Some("artifacts/observe-gconv.yaml")
    );
    assert_eq!(
        patch.variants,
        [
            Variant {
                name: "override".into(),
                worker: WorkerKind::Tetragon,
                when: Some(When::from([(
                    "tetragon.uprobe_regs_change".to_owned(),
                    FactValue::Bool(true)
                )])),
                artifacts: VariantArtifacts {
                    enforce: "artifacts/override-gconv.yaml".into(),
                    monitor: None
                },
                options: Value::Null,
            },
            Variant {
                name: "kill".into(),
                worker: WorkerKind::Tetragon,
                when: None,
                artifacts: VariantArtifacts {
                    enforce: "artifacts/deny-gconv.yaml".into(),
                    monitor: None
                },
                options: Value::Null,
            },
        ]
    );
}

#[test]
fn a_manifest_cannot_carry_assignments() {
    let manifest = MANIFEST.replacen('{', r#"{ "assignments": {},"#, 1);
    assert!(serde_json::from_str::<Package>(&manifest).is_err());
}

/// Patch manager, then package, then patches and assignments, then instances.
#[test]
fn the_manager_holds_packages_and_a_package_holds_its_assignments() {
    let mut package: Package = serde_json::from_str(MANIFEST).unwrap();
    let assignment = Assignment {
        patch: "block-gconv-module".into(),
        requested: PatchSelection {
            mode: Mode::Enforce,
            variant: None,
        },
        active: Some(Instance {
            name: "vp-cve-2024-2961-block-gconv-module".into(),
            patch: "CVE-2024-2961/block-gconv-module".into(),
            package_version: package.version.clone(),
            variant: "override".into(),
            mode: Mode::Enforce,
            worker: WorkerKind::Tetragon,
            file: PathBuf::from("/storage/vp/CVE-2024-2961/artifacts/override-gconv.yaml"),
            options: Value::Null,
        }),
        candidate: None,
        reason: Reason::Promote,
        phase: Phase::Stable,
        error: None,
    };
    package
        .assignments
        .insert(assignment.patch.clone(), assignment);

    let mut manager = PatchManager::default();
    assert!(manager.policy.is_none());
    manager.packages.insert(package.id.clone(), package);

    let stored = &manager.packages["CVE-2024-2961"].assignments["block-gconv-module"];
    assert_eq!(stored.phase, Phase::Stable);
    assert_eq!(stored.requested.mode, Mode::Enforce);
    let active = stored.active.as_ref().unwrap();
    assert_eq!(active.variant, "override");
    assert!(active.file.ends_with("artifacts/override-gconv.yaml"));
    assert!(stored.candidate.is_none());
}

#[test]
fn a_variant_can_name_the_ebpf_worker_its_own_monitor_file_and_options() {
    let variant: Variant = serde_json::from_str(
        r#"{
            "name": "native",
            "worker": "ebpf",
            "when": { "ebpf.btf": true, "ebpf.kernel": "6.8", "ebpf.cpus": 4 },
            "artifacts": { "enforce": "artifacts/deny.o", "monitor": "artifacts/observe.o" },
            "options": { "attach": [{ "type": "uprobe", "symbol": "inflateGetHeader" }] }
        }"#,
    )
    .unwrap();
    assert_eq!(variant.worker, WorkerKind::Ebpf);
    assert_eq!(
        variant.artifacts.monitor.as_deref(),
        Some("artifacts/observe.o")
    );
    // Facts are a map of names to required values.
    let when = variant.when.unwrap();
    assert_eq!(when["ebpf.btf"], FactValue::Bool(true));
    assert_eq!(when["ebpf.kernel"], FactValue::Text("6.8".into()));
    assert_eq!(when["ebpf.cpus"], FactValue::Number(4));
    // Options are kept as written, for the worker to read.
    assert_eq!(variant.options["attach"][0]["symbol"], "inflateGetHeader");
}

#[test]
fn unknown_workers_and_fields_are_rejected() {
    for json in [
        r#"{"name": "v", "worker": "kprobe", "artifacts": {"enforce": "a"}}"#,
        r#"{"name": "v", "worker": "tetragon", "artifacts": {}}"#,
        r#"{"name": "v", "worker": "tetragon", "when": {"host.arch": []}, "artifacts": {"enforce": "a"}}"#,
        r#"{"name": "v", "worker": "tetragon", "when": {"host.arch": [["x86_64"]]}, "artifacts": {"enforce": "a"}}"#,
        r#"{"name": "v", "worker": "tetragon", "when": {"host.arch": {"is": "x86_64"}}, "artifacts": {"enforce": "a"}}"#,
        r#"{"name": "v", "worker": "tetragon", "when": {"host.distro_version": 22.04}, "artifacts": {"enforce": "a"}}"#,
        r#"{"name": "v", "worker": "tetragon", "mode": "monitor", "artifacts": {"enforce": "a"}}"#,
    ] {
        assert!(serde_json::from_str::<Variant>(json).is_err(), "{json}");
    }
}

#[test]
fn a_fact_value_may_be_a_list_of_alternatives() {
    let variant: Variant = serde_json::from_str(
        r#"{
            "name": "lib64",
            "worker": "tetragon",
            "when": { "host.arch": ["x86_64", "aarch64"], "host.kernel": ">=5.15 <6.8" },
            "artifacts": { "enforce": "artifacts/deny.yaml" }
        }"#,
    )
    .unwrap();
    let when = variant.when.unwrap();
    let arch = &when["host.arch"];
    assert_eq!(
        *arch,
        FactValue::AnyOf(vec![FactValue::Text("x86_64".into()), FactValue::Text("aarch64".into())])
    );
    assert_eq!(arch.alternatives().len(), 2);
    // One value is its own only alternative.
    let kernel = &when["host.kernel"];
    assert_eq!(kernel.alternatives(), [FactValue::Text(">=5.15 <6.8".into())]);
}
