use super::{EbpfHandler, Plan};
use crate::{
    command::{Mode, VpPolicy},
    package,
    patch::{PatchManager, PatchSpec},
};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};
use tokio::sync::watch;

const ID: &str = "CVE-2026-109619";

fn example() -> PathBuf {
    Path::new("../cve-examples").join(ID)
}

fn build_fixture(dir: &Path, name: &str, offset: u32, dwarf: bool) -> PathBuf {
    let binary = dir.join(name);
    let flags = if dwarf {
        ["-g", "-gz=none"]
    } else {
        ["-g0", "-gz=none"]
    };
    let result = Command::new("cc")
        .args(flags)
        .arg(format!("-DFIELD_OFFSET={offset}"))
        .arg(example().join("tests/php_fixture.c"))
        .arg("-o")
        .arg(&binary)
        .output()
        .expect("invoke fixture compiler");
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    binary
}

fn stage(root: &Path, target: &Path) {
    let source = example();
    let destination = root.join(ID);
    fs::create_dir_all(destination.join("artifacts")).unwrap();
    let manifest = fs::read_to_string(source.join("manifest.yaml")).unwrap();
    fs::write(
        destination.join("manifest.yaml"),
        manifest.replace(
            "/usr/lib/apache2/modules/libphp8.5.so",
            target.to_str().unwrap(),
        ),
    )
    .unwrap();
    for artifact in [
        "artifacts/observe_php_upload.bpf.o",
        "artifacts/disable_php_upload.bpf.o",
    ] {
        fs::copy(source.join(artifact), destination.join(artifact)).unwrap();
    }
}

fn load(root: &Path, mode: Mode) -> PatchSpec {
    let package = package::load(root, ID).unwrap();
    let variant = package
        .variants
        .iter()
        .find(|v| v.mode == Some(mode))
        .unwrap();
    package::load_variant(root, &package, variant).unwrap()
}

#[test]
fn php_upload_package_resolves_target_layout_and_validates_modes() {
    let tmp = tempfile::tempdir().unwrap();
    for offset in [8, 24] {
        let binary = build_fixture(tmp.path(), &format!("php-{offset}"), offset, true);
        stage(tmp.path(), &binary);
        let monitor = load(tmp.path(), Mode::Monitor);
        let enforce = load(tmp.path(), Mode::Enforce);
        for spec in [&monitor, &enforce] {
            let plan = Plan::build(spec).unwrap();
            let [hook] = plan.hooks.as_slice() else {
                panic!("expected one PHP entry hook")
            };
            let target = hook.resolve(&spec.native.structures).unwrap();
            assert_eq!(target.layout, [offset]);
            assert!(target.offset.unwrap() > 0);
        }
        let mut mismatched = monitor;
        mismatched.artifact = enforce.artifact;
        assert!(Plan::build(&mismatched).is_err());
    }

    let no_dwarf = build_fixture(tmp.path(), "php-without-dwarf", 8, false);
    stage(tmp.path(), &no_dwarf);
    let spec = load(tmp.path(), Mode::Monitor);
    let plan = Plan::build(&spec).unwrap();
    let error = plan.hooks[0]
        .resolve(&spec.native.structures)
        .err()
        .expect("missing DWARF must prevent deployment");
    assert!(format!("{error:#}").contains("missing DWARF member _multipart_event_formdata.name"));
}

#[tokio::test]
#[ignore = "requires an isolated Linux x86-64 VM with BPF privileges and the user-write helper"]
async fn live_php_upload_package() {
    let tmp = tempfile::tempdir().unwrap();
    let binary = build_fixture(tmp.path(), "php-fixture", 24, true);
    stage(tmp.path(), &binary);

    let mut manager = PatchManager::default();
    manager
        .register(Box::<EbpfHandler>::default())
        .await
        .unwrap();
    let (policy, mut updates) = watch::channel(VpPolicy::default());
    for (mode, status, expected) in [
        (Mode::Monitor, "monitoring", "P"),
        (Mode::Enforce, "enabled", "X"),
        (Mode::Monitor, "monitoring", "P"),
    ] {
        policy.send_replace(VpPolicy {
            packages: vec![ID.into()],
            modes: [(ID.to_owned(), mode)].into(),
        });
        manager.process(tmp.path(), &mut updates).await;
        let patches = manager.dump_patches();
        let [instance] = patches["patches"].as_array().unwrap().as_slice() else {
            panic!("expected exactly one instance after transition: {patches}");
        };
        assert_eq!(instance["report"]["status"], status, "{patches}");
        assert!(Command::new(&binary)
            .arg(expected)
            .status()
            .unwrap()
            .success());
        manager.poll(&updates).await;
        let patches = manager.dump_patches();
        let deployment = &patches["patches"][0]["report"]["extended_info"]["deployments"][0];
        assert_eq!(deployment["layout"], serde_json::json!([24]));
        let counters = &deployment["counters"];
        assert_eq!(counters["progress_fields"], 1);
        if mode == Mode::Enforce {
            assert_eq!(counters["interventions"], 1);
            assert_eq!(counters["write_failures"], 0);
        } else {
            assert!(counters.get("interventions").is_none());
        }
    }

    policy.send_replace(VpPolicy::default());
    manager.process(tmp.path(), &mut updates).await;
    assert_eq!(manager.dump_patches()["patches"], serde_json::json!([]));
    assert!(Command::new(&binary).arg("P").status().unwrap().success());
}
