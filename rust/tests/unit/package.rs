use super::{load, load_variant};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

const ID: &str = "CVE-2024-0582";

fn stage(dir: &Path, artifact: &str, extra: &str) {
    fs::write(
        dir.join("manifest.yaml"),
        format!(
            "apiVersion: vp/v1alpha1
kind: PatchPackage
metadata: {{ id: {ID}, version: '1.0.0' }}
variants:
  - name: example
    worker: tetragon
    artifact: {artifact}
{extra}"
        ),
    )
    .unwrap();
}

#[test]
fn identity_is_stable_and_includes_artifact_content() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join(ID);
    fs::create_dir(&dir).unwrap();
    stage(&dir, "rule.yaml", "");
    fs::write(dir.join("rule.yaml"), "one").unwrap();
    let read = || {
        let package = load(root.path(), ID).unwrap();
        load_variant(root.path(), &package, &package.variants[0])
            .unwrap()
            .fingerprint
    };
    let first = read();
    assert_eq!(first, read());
    fs::write(dir.join("rule.yaml"), "two").unwrap();
    assert_ne!(first, read());
}

#[test]
fn reject_unsafe_artifacts_and_unsupported_conditions() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join(ID);
    fs::create_dir(&dir).unwrap();
    fs::write(root.path().join("outside"), "unused").unwrap();
    symlink(root.path(), dir.join("link")).unwrap();
    for path in [
        "../outside",
        "link/outside",
        root.path().join("outside").to_str().unwrap(),
    ] {
        stage(&dir, path, "");
        let package = load(root.path(), ID).unwrap();
        assert!(load_variant(root.path(), &package, &package.variants[0]).is_err());
    }
    fs::write(dir.join("rule.yaml"), "unused").unwrap();
    for condition in [
        "    when: unavailable",
        "    when: null",
        "    when: {}",
        "    when: {tetragon.unknown_probe: true}",
        "    when: {tetragon.uprobe_regs_change: 'true'}",
        "requires: {arch: [x86_64]}",
    ] {
        stage(&dir, "rule.yaml", condition);
        assert!(load(root.path(), ID).is_err(), "accepted {condition}");
    }
    stage(
        &dir,
        "rule.yaml",
        "    when: {tetragon.uprobe_regs_change: false}",
    );
    let package = load(root.path(), ID).unwrap();
    assert!(
        !package.variants[0]
            .when
            .as_ref()
            .unwrap()
            .uprobe_regs_change
    );
}
