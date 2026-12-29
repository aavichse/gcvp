//! Loading a package from disk: what a valid package is.

mod common;

use common::{GCONV, GCONV_FILES, GCONV_MANIFEST};
use darust::package::load;
use darust::patch::WorkerKind;
use darust::policy::Mode;
use std::path::{Path, PathBuf};

fn examples() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("cve-examples")
}

/// A package directory with `manifest`, and why loading it fails.
fn rejected(manifest: &str) -> String {
    let vp_dir = common::temp_dir("package");
    common::write_package(&vp_dir, GCONV, manifest, GCONV_FILES);
    format!("{:#}", load(&vp_dir, GCONV).expect_err(manifest))
}

#[test]
fn a_package_is_read_from_its_directory() {
    let vp_dir = common::temp_dir("package");
    common::write_package(&vp_dir, GCONV, GCONV_MANIFEST, GCONV_FILES);

    let package = load(&vp_dir, GCONV).unwrap();
    assert_eq!(package.id, GCONV);
    assert_eq!(package.version, "2.0.0");
    assert!(package.assignments.is_empty());

    let [patch] = package.patches.as_slice() else {
        panic!("expected one patch")
    };
    let [first, second] = patch.variants.as_slice() else {
        panic!("expected two variants")
    };
    assert_eq!((first.name.as_str(), second.name.as_str()), ("override", "kill"));
    // Each variant has its own enforce file and shares the patch's monitor file.
    assert_eq!(
        patch.artifact(first, Mode::Enforce),
        Some("artifacts/override-gconv.yaml")
    );
    assert_eq!(
        patch.artifact(second, Mode::Enforce),
        Some("artifacts/deny-gconv.yaml")
    );
    for variant in &patch.variants {
        assert_eq!(
            patch.artifact(variant, Mode::Monitor),
            Some("artifacts/observe-gconv.yaml")
        );
    }
    assert_eq!(
        package
            .read_artifact(&vp_dir, "artifacts/deny-gconv.yaml")
            .unwrap(),
        b"kill"
    );
}

#[test]
fn the_tetragon_examples_are_valid_packages() {
    for (id, patch, variants) in [
        ("CVE-2024-2961", "block-gconv-module", &["override", "kill"][..]),
        ("CVE-2024-0582", "block-pbuf-ring", &["deny"][..]),
    ] {
        let package = load(&examples(), id).unwrap();
        assert_eq!(package.patches.len(), 1, "{id}");
        assert_eq!(package.patches[0].name, patch);
        let names: Vec<_> = package.patches[0]
            .variants
            .iter()
            .map(|variant| variant.name.as_str())
            .collect();
        assert_eq!(names, variants, "{id}");
        assert!(package.patches[0]
            .variants
            .iter()
            .all(|variant| variant.worker == WorkerKind::Tetragon));
    }
}

#[test]
fn the_ebpf_examples_still_have_v1_manifests() {
    for id in ["CVE-2022-37434", "CVE-2026-109619"] {
        let error = format!("{:#}", load(&examples(), id).unwrap_err());
        assert!(error.contains("invalid manifest"), "{id}: {error}");
    }
}

#[test]
fn the_package_id_must_be_a_cve_id() {
    let vp_dir = common::temp_dir("package");
    for id in ["", "..", "../CVE-2024-2961", "CVE-2024-29", "cve-2024-2961", "CVE-2024-2961/x"] {
        let error = format!("{:#}", load(&vp_dir, id).unwrap_err());
        assert!(error.contains("invalid package ID"), "{id}: {error}");
    }
}

#[test]
fn a_missing_package_is_an_error() {
    let vp_dir = common::temp_dir("package");
    let error = format!("{:#}", load(&vp_dir, GCONV).unwrap_err());
    assert!(error.contains("manifest.yaml"), "{error}");
}

#[test]
fn the_manifest_must_be_a_v2_package_with_the_same_id() {
    assert!(rejected(&GCONV_MANIFEST.replace("vp/v2", "vp/v1alpha1")).contains("expected apiVersion vp/v2"));
    assert!(rejected(&GCONV_MANIFEST.replace("kind: Package", "kind: PatchPackage"))
        .contains("expected apiVersion vp/v2 and kind Package"));
    assert!(rejected(&GCONV_MANIFEST.replace("id: CVE-2024-2961", "id: CVE-2024-0582"))
        .contains("the manifest is for CVE-2024-0582, not CVE-2024-2961"));
    assert!(rejected(&GCONV_MANIFEST.replace("version: 2.0.0", "version: ' '")).contains("empty version"));
    assert!(rejected(&GCONV_MANIFEST.replace("summary: glibc", "extra: 1\nsummary: glibc"))
        .contains("unknown field"));
    assert!(rejected("not: [valid").contains("invalid manifest"));
}

#[test]
fn names_are_unique_lowercase_words() {
    assert!(rejected(&GCONV_MANIFEST.replace("name: block-gconv-module", "name: Block_Gconv"))
        .contains("invalid patch name"));
    assert!(rejected(&GCONV_MANIFEST.replace("name: kill", "name: Kill 9")).contains("invalid variant name"));
    assert!(rejected(&GCONV_MANIFEST.replace("name: kill", "name: override"))
        .contains("variant override is defined twice"));

    let second_patch = "
  - name: block-gconv-module
    summary: Again
    artifacts:
      monitor: artifacts/observe-gconv.yaml
    variants:
      - name: kill
        worker: tetragon
        artifacts:
          enforce: artifacts/deny-gconv.yaml
";
    assert!(rejected(&format!("{GCONV_MANIFEST}{second_patch}"))
        .contains("patch block-gconv-module is defined twice"));
}

#[test]
fn every_variant_needs_a_file_for_each_mode() {
    // Without the patch's default, a variant must bring its own monitor file.
    let no_default = GCONV_MANIFEST.replace(
        "    artifacts:\n      monitor: artifacts/observe-gconv.yaml\n",
        "",
    );
    assert!(rejected(&no_default).contains("has no monitor file and the patch has no default"));

    let own_monitor = no_default.replace(
        "enforce: artifacts/override-gconv.yaml",
        "enforce: artifacts/override-gconv.yaml\n          monitor: artifacts/observe-gconv.yaml",
    );
    assert!(rejected(&own_monitor).contains("variant kill has no monitor file"));

    assert!(rejected(&GCONV_MANIFEST.replace("deny-gconv.yaml", "absent.yaml"))
        .contains("missing file \"artifacts/absent.yaml\""));
    assert!(rejected(&GCONV_MANIFEST.replace("observe-gconv.yaml", "absent.yaml"))
        .contains("missing file \"artifacts/absent.yaml\""));
}

#[test]
fn files_must_stay_inside_the_package() {
    for path in ["../CVE-2024-2961/artifacts/deny-gconv.yaml", "/etc/passwd", "./artifacts/../artifacts/deny-gconv.yaml"] {
        let manifest = GCONV_MANIFEST.replace("artifacts/deny-gconv.yaml", path);
        assert!(rejected(&manifest).contains("invalid file path"), "{path}");
    }

    let vp_dir = common::temp_dir("package");
    common::write_package(&vp_dir, GCONV, GCONV_MANIFEST, GCONV_FILES);
    let link = vp_dir.join(GCONV).join("artifacts/deny-gconv.yaml");
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink("/etc/hostname", &link).unwrap();
    let error = format!("{:#}", load(&vp_dir, GCONV).unwrap_err());
    assert!(error.contains("symlink in file path"), "{error}");
}

#[test]
fn a_patch_needs_a_variant_and_a_package_needs_a_patch() {
    let no_variants = "\
apiVersion: vp/v2
kind: Package
id: CVE-2024-2961
version: 2.0.0
summary: s
patches:
  - name: empty
    summary: s
    variants: []
";
    assert!(rejected(no_variants).contains("patch empty has no variant"));
    assert!(rejected(&no_variants.replace(
        "patches:\n  - name: empty\n    summary: s\n    variants: []\n",
        "patches: []\n"
    ))
    .contains("the package has no patch"));
}

#[test]
fn a_fact_belongs_to_the_variants_own_worker() {
    for fact in ["ebpf.btf", "kernel.version", "tetragon", "tetragon.", "uprobe_regs_change"] {
        let manifest = GCONV_MANIFEST.replace("tetragon.uprobe_regs_change", fact);
        assert!(
            rejected(&manifest).contains(&format!("fact {fact} is not a tetragon fact")),
            "{fact}"
        );
    }
}

/// The gconv manifest whose first variant requires `when` in place of its Tetragon fact.
fn with_when(when: &str) -> String {
    GCONV_MANIFEST.replace("when: {tetragon.uprobe_regs_change: true}", &format!("when: {when}"))
}

#[test]
fn a_variant_of_any_worker_may_require_host_facts() {
    let vp_dir = common::temp_dir("package");
    for when in [
        r#"{host.kernel: ">=5.15 <6.8"}"#,
        r#"{host.kernel: "6.8"}"#,
        r#"{host.kernel: [">=5.15 <6.0", ">=6.8.1"]}"#,
        "{host.arch: x86_64}",
        "{host.arch: [x86_64, aarch64], host.distro: [rhel, fedora]}",
        r#"{host.distro: opensuse-leap, host.distro_version: ">=15.4"}"#,
        // Host facts stand next to the facts of the variant's own worker.
        "{host.arch: x86_64, tetragon.uprobe_regs_change: true}",
    ] {
        common::write_package(&vp_dir, GCONV, &with_when(when), GCONV_FILES);
        let package = load(&vp_dir, GCONV).unwrap_or_else(|err| panic!("{when}: {err:#}"));
        assert!(package.patches[0].variants[0].when.is_some(), "{when}");
    }
}

#[test]
fn an_unknown_host_fact_or_a_malformed_value_is_refused() {
    for (when, why) in [
        ("{host.cpus: 4}", "host.cpus takes text"),
        ("{host.libc: glibc}", "host.libc is not a host fact the agent knows"),
        ("{host.: x}", "host. is not a host fact the agent knows"),
        // A version is text: without quotes YAML reads a number.
        ("{host.kernel: 6}", "host.kernel takes text"),
        ("{host.arch: true}", "host.arch takes text"),
        (r#"{host.kernel: ""}"#, "an empty version condition"),
        (r#"{host.kernel: ">=5.x"}"#, "invalid version in \">=5.x\""),
        (r#"{host.kernel: ">= 5.15"}"#, "invalid version in \">=\""),
        (r#"{host.kernel: "~5.15"}"#, "invalid version in \"~5.15\""),
        (r#"{host.kernel: "5.15-generic"}"#, "invalid version in \"5.15-generic\""),
        (r#"{host.distro_version: [">=22.04", "jammy"]}"#, "invalid version in \"jammy\""),
        ("{host.arch: X86_64}", "host.arch: invalid name \"X86_64\""),
        ("{host.distro: Ubuntu}", "host.distro: invalid name \"Ubuntu\""),
        (r#"{host.distro: "red hat"}"#, "host.distro: invalid name \"red hat\""),
    ] {
        let error = rejected(&with_when(when));
        assert!(error.contains(why), "{when}: {error}");
        assert!(error.contains("patch block-gconv-module, variant override"), "{when}: {error}");
    }
    // Without quotes 22.04 is a number with a fraction, which no fact takes.
    assert!(rejected(&with_when("{host.distro_version: 22.04}")).contains("invalid manifest"));
}
