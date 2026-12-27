use super::*;
use crate::{
    command::{Mode, VpPolicy},
    package,
    patch::PatchManager,
};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};
use tokio::sync::watch;

const ID: &str = "CVE-2022-37434";

fn root() -> PathBuf {
    PathBuf::from("../cve-examples")
}
fn read(root: &Path) -> Result<PatchSpec> {
    read_mode(root, Mode::Enforce)
}
fn read_mode(root: &Path, mode: Mode) -> Result<PatchSpec> {
    let package = package::load(root, ID)?;
    let variant = package
        .variants
        .iter()
        .find(|v| v.mode == Some(mode))
        .unwrap();
    package::load_variant(root, &package, variant)
}

#[test]
fn zlib_plan_and_validation() {
    let mut spec = read(&root()).unwrap();
    let mut monitor = read_mode(&root(), Mode::Monitor).unwrap();
    assert_eq!(
        Plan::build(&monitor).unwrap().hooks[0].program,
        "observe_header"
    );
    assert_ne!(monitor.fingerprint, spec.fingerprint);
    std::mem::swap(&mut spec.artifact, &mut monitor.artifact);
    assert!(Plan::build(&spec).is_err());
    assert!(Plan::build(&monitor).is_err());
    std::mem::swap(&mut spec.artifact, &mut monitor.artifact);
    let plan = Plan::build(&spec).unwrap();
    assert_eq!(plan.hooks.len(), 1);
    assert_eq!(plan.hooks[0].program, "deny_header");
    let target = plan.hooks[0].resolve(&[]).unwrap();
    assert!(target.offset.unwrap() > 0);
    assert!(target.identity.is_some());
    let original = spec.native.clone();
    spec.native.attach.clear();
    assert_eq!(Plan::build(&spec).unwrap().hooks, original.attach);
    spec.native = original.clone();
    spec.native.counters.push("missing".into());
    assert!(Plan::build(&spec).is_err());
    spec.native = original.clone();
    spec.native.attach[0].target = Target::Xdp {
        interface: "lo".into(),
    };
    assert!(Plan::build(&spec).is_err());
    spec.native = original;
    spec.native.tail_calls.push(Slot {
        map: "interventions".into(),
        index: 0,
        program: "deny_header".into(),
    });
    assert!(Plan::build(&spec).is_err());
}

#[tokio::test]
async fn mode_selection_precedes_variant_order_and_never_falls_through() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join(ID);
    fs::create_dir(&dir).unwrap();
    let manifest = dir.join("manifest.yaml");
    let header=format!("apiVersion: vp/v1alpha1\nkind: PatchPackage\nmetadata: {{id: {ID}, version: '1'}}\nvariants:\n");
    let monitor = "  - {name: watch, mode: monitor, worker: ebpf, artifact: absent.o}\n";
    let enforce = "  - {name: deny, mode: enforce, worker: ebpf, artifact: deny.o}\n";
    let legacy = "  - {name: legacy, worker: ebpf, artifact: deny.o}\n";
    fs::copy(
        root().join(ID).join("artifacts/deny_inflate_header.bpf.o"),
        dir.join("deny.o"),
    )
    .unwrap();
    for variants in [
        enforce.to_owned(),
        format!("{monitor}{legacy}"),
        monitor.replace("monitor", "null"),
        monitor.replace("monitor", "observe"),
    ] {
        fs::write(&manifest, format!("{header}{variants}")).unwrap();
        assert!(package::load(tmp.path(), ID).is_err());
    }
    let mut manager = PatchManager::default();
    manager
        .register(Box::<EbpfHandler>::default())
        .await
        .unwrap();
    let (tx, mut rx) = watch::channel(VpPolicy {
        packages: vec![ID.into()],
        ..Default::default()
    });
    fs::write(&manifest, format!("{header}{enforce}{monitor}")).unwrap();
    manager.process(tmp.path(), &mut rx).await;
    assert!(manager.dump_packages()["packages"][0]["error"]
        .as_str()
        .unwrap()
        .contains("absent.o"));
    assert_eq!(manager.dump_patches()["patches"], json!([]));
    fs::write(&manifest, format!("{header}{legacy}")).unwrap();
    tx.send_modify(|policy| {
        policy.modes.insert(ID.into(), Mode::Monitor);
    });
    manager.process(tmp.path(), &mut rx).await;
    assert!(manager.dump_packages()["packages"][0]["error"]
        .as_str()
        .unwrap()
        .contains("does not declare"));
    assert_eq!(manager.dump_patches()["patches"], json!([]));
}

#[tokio::test]
async fn pending_reuse_and_removal() {
    let mut spec = read(&root()).unwrap();
    let Target::Uprobe { library, .. } = &mut spec.native.attach[0].target else {
        panic!()
    };
    *library = PathBuf::from("/unavailable/test-libz.so");
    let mut handler = EbpfHandler::default();
    let handle = handler.resolve_handle(&spec);
    handler.apply(&spec, &handle).await.unwrap();
    let first = handler.inventory().await.unwrap();
    assert_eq!(first[&handle].status, Status::Pending);
    handler.apply(&spec, &handle).await.unwrap();
    assert_eq!(first, handler.inventory().await.unwrap());
    handler.remove(&handle).await.unwrap();
    assert!(handler.inventory().await.unwrap().is_empty());
}

#[test]
fn config_changes_revision() {
    let temp = tempfile::tempdir().unwrap();
    let src = root().join(ID);
    let dst = temp.path().join(ID);
    fs::create_dir_all(dst.join("artifacts")).unwrap();
    let obj = "artifacts/deny_inflate_header.bpf.o";
    fs::copy(src.join(obj), dst.join(obj)).unwrap();
    let yaml = fs::read_to_string(src.join("manifest.yaml")).unwrap();
    fs::write(
        dst.join("manifest.yaml"),
        yaml.replace("libz.so.1", "other.so"),
    )
    .unwrap();
    assert_ne!(
        read(&root()).unwrap().fingerprint,
        read(temp.path()).unwrap().fingerprint
    );
    fs::write(
        dst.join("manifest.yaml"),
        yaml.replace("type: uprobe", "type: unknown"),
    )
    .unwrap();
    assert!(read(temp.path()).is_err());
}

// Run in a disposable VM. Scope the system-wide link to a private copy of
// libz. A new process maps the same inode for each independent assertion.
#[tokio::test]
#[ignore = "requires an isolated x86-64 VM with BPF privileges and the built zlib harness"]
async fn live_assignment() {
    let tmp = tempfile::tempdir().unwrap();
    let lib = tmp.path().join("libz.so.1");
    let src = root().join(ID);
    let dst = tmp.path().join(ID);
    fs::create_dir_all(dst.join("artifacts")).unwrap();
    for obj in [
        "artifacts/deny_inflate_header.bpf.o",
        "artifacts/observe_inflate_header.bpf.o",
    ] {
        fs::copy(src.join(obj), dst.join(obj)).unwrap();
    }
    fs::write(
        dst.join("manifest.yaml"),
        fs::read_to_string(src.join("manifest.yaml"))
            .unwrap()
            .replace("libz.so.1", lib.to_str().unwrap()),
    )
    .unwrap();
    let call = |mode: &str| {
        assert!(Command::new(src.join("build/test_inflate_header"))
            .env("LD_LIBRARY_PATH", tmp.path())
            .arg(mode)
            .status()
            .unwrap()
            .success());
    };
    let mut manager = PatchManager::default();
    manager
        .register(Box::<EbpfHandler>::default())
        .await
        .unwrap();
    let (tx, mut rx) = watch::channel(VpPolicy {
        packages: vec![ID.into()],
        ..Default::default()
    });
    let policy = |mode| VpPolicy {
        packages: vec![ID.into()],
        modes: [(ID.into(), mode)].into(),
    };
    manager.process(tmp.path(), &mut rx).await;
    let snapshot = |m: &PatchManager| m.dump_patches()["patches"][0]["report"].clone();
    assert_eq!(snapshot(&manager)["status"], "pending");
    fs::copy("/usr/lib/x86_64-linux-gnu/libz.so.1", &lib).unwrap();
    call("--baseline");
    manager.poll(&rx).await;
    let monitor = snapshot(&manager);
    assert_eq!(monitor["status"], "monitoring");
    call("--baseline");
    manager.poll(&rx).await;
    assert_eq!(
        snapshot(&manager)["extended_info"]["deployments"][0]["counters"]["would_block"],
        1
    );
    tx.send_replace(policy(Mode::Enforce));
    manager.process(tmp.path(), &mut rx).await;
    let report = snapshot(&manager);
    println!("{report}");
    if std::env::var_os("VP_EXPECT_UNSUPPORTED").is_some() {
        assert_eq!(report["status"], "error");
        assert!(report["error"]
            .as_str()
            .unwrap()
            .contains("kernel rejected"));
        call("--baseline");
        manager.poll(&rx).await;
        let state = manager.dump_patches();
        let fallback = &state["patches"][1]["report"];
        assert_eq!(fallback["status"], "monitoring");
        assert_eq!(
            fallback["worker_internal_id"],
            monitor["worker_internal_id"]
        );
        assert_eq!(
            fallback["extended_info"]["deployments"][0]["counters"]["would_block"],
            2
        );
    } else {
        assert_eq!(report["status"], "enabled");
        assert_eq!(
            manager.dump_patches()["patches"].as_array().unwrap().len(),
            1
        );
        call("--protected");
        manager.poll(&rx).await;
        let after = snapshot(&manager);
        assert_eq!(after["worker_internal_id"], report["worker_internal_id"]);
        assert_eq!(
            after["extended_info"]["deployments"][0]["counters"]["interventions"],
            1
        );
        assert_eq!(
            after["extended_info"]["deployments"][0]["attachments"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        // Replacing a library at the same path must create another binding
        // without changing the worker ID or loading a second object.
        fs::rename(&lib, tmp.path().join("old.so")).unwrap();
        fs::copy("/usr/lib/x86_64-linux-gnu/libz.so.1", &lib).unwrap();
        manager.poll(&rx).await;
        let replaced = snapshot(&manager);
        assert_eq!(replaced["worker_internal_id"], report["worker_internal_id"]);
        assert_eq!(
            replaced["extended_info"]["deployments"][0]["attachments"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        call("--protected");
        // The variant name stays constant. A verified revision should retire
        // the old handle. A subsequent malformed replacement must not do so.
        let manifest = dst.join("manifest.yaml");
        let yaml = fs::read_to_string(&manifest).unwrap();
        fs::write(&manifest, yaml.replace("1.2.0", "1.2.1")).unwrap();
        manager.process(tmp.path(), &mut rx).await;
        let newer = snapshot(&manager);
        assert_eq!(newer["status"], "enabled");
        assert_ne!(newer["worker_internal_id"], report["worker_internal_id"]);
        assert_eq!(
            manager.dump_patches()["patches"].as_array().unwrap().len(),
            1
        );
        fs::write(
            &manifest,
            yaml.replace("program: deny_header", "program: missing_entry"),
        )
        .unwrap();
        manager.process(tmp.path(), &mut rx).await;
        let states = manager.dump_patches();
        let patches = states["patches"].as_array().unwrap();
        assert_eq!(patches.len(), 2);
        assert!(patches.iter().any(|p| p["report"]["status"] == "error"));
        assert!(patches.iter().any(|p| p["report"]["status"] == "enabled"));
        call("--protected");
        fs::write(&manifest, yaml).unwrap();
        // A fresh worker replays the assignment after all old links close.
        drop(manager);
        call("--baseline");
        manager = PatchManager::default();
        manager
            .register(Box::<EbpfHandler>::default())
            .await
            .unwrap();
        manager.process(tmp.path(), &mut rx).await;
        assert_ne!(
            snapshot(&manager)["worker_internal_id"],
            report["worker_internal_id"]
        );
        call("--protected");
    }
    tx.send_replace(policy(Mode::Monitor));
    manager.process(tmp.path(), &mut rx).await;
    assert_eq!(
        manager.dump_patches()["patches"].as_array().unwrap().len(),
        1
    );
    assert_eq!(snapshot(&manager)["status"], "monitoring");
    call("--baseline");
    manager.poll(&rx).await;
    assert!(
        snapshot(&manager)["extended_info"]["deployments"][0]["counters"]["would_block"]
            .as_u64()
            .unwrap()
            >= 1
    );
    tx.send_replace(VpPolicy::default());
    manager.process(tmp.path(), &mut rx).await;
    assert_eq!(manager.dump_patches()["patches"], json!([]));
    call("--baseline");
}

#[test]
fn resolve_two_layouts() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("layout.c");
    let binary = tmp.path().join("layout.so");
    let fields = [Field {
        name: "record".into(),
        member: "count".into(),
        map: "offsets".into(),
        index: 0,
    }];
    for size in [4, 16] {
        fs::write(
            &src,
            format!(
                "struct record {{char pad[{size}]; int count;}};
             int read_count(struct record *p) {{return p->count;}}"
            ),
        )
        .unwrap();
        assert!(Command::new("cc")
            .args(["-g", "-fPIC", "-shared", "-o"])
            .arg(&binary)
            .arg(&src)
            .status()
            .unwrap()
            .success());
        let (_, offsets) =
            types::resolve(&fs::File::open(&binary).unwrap(), "read_count", &fields).unwrap();
        assert_eq!(offsets, [size]);
    }
}

#[test]
#[ignore = "requires a disposable VM with TCX, tracefs and the mixed BPF fixture"]
fn live_mixed() {
    let tmp = tempfile::tempdir().unwrap();
    let id = "CVE-2099-0001";
    let dst = tmp.path().join(id);
    fs::create_dir(&dst).unwrap();
    fs::write(
        dst.join("manifest.yaml"),
        include_str!("../../tests/ebpf/manifest.yaml"),
    )
    .unwrap();
    fs::copy("target/mixed.bpf.o", dst.join("mixed.bpf.o")).unwrap();
    let package = package::load(tmp.path(), id).unwrap();
    let mut spec = package::load_variant(tmp.path(), &package, &package.variants[0]).unwrap();
    let lib = tmp.path().join("libz.so.1");
    fs::copy("/usr/lib/x86_64-linux-gnu/libz.so.1", &lib).unwrap();
    let Target::Uprobe { library, .. } = &mut spec.native.attach[0].target else {
        panic!()
    };
    *library = lib;
    let mut runtime = Runtime::new(spec).unwrap();
    let report = runtime.reconcile(true);
    println!("{report:?}");
    assert_eq!(report.status, Status::Monitoring);
    let d = &report.extended_info["deployments"][0];
    assert_eq!(d["programs"].as_array().unwrap().len(), 4);
    assert_eq!(d["attachments"].as_array().unwrap().len(), 3);
    let call = || {
        assert!(
            Command::new(root().join(ID).join("build/test_inflate_header"))
                .env("LD_LIBRARY_PATH", tmp.path())
                .arg("--baseline")
                .status()
                .unwrap()
                .success()
        )
    };
    call();
    let count = |r: &mut Runtime| {
        r.reconcile(true).extended_info["deployments"][0]["counters"]["hits"]
            .as_u64()
            .unwrap()
    };
    assert_eq!(count(&mut runtime), 2);
    runtime
        .deployments
        .values()
        .next()
        .unwrap()
        .map("stages")
        .unwrap()
        .delete(&0u32.to_ne_bytes())
        .unwrap();
    call();
    assert_eq!(runtime.reconcile(false).status, Status::Degraded);
    assert_eq!(count(&mut runtime), 2);
    call();
    assert_eq!(count(&mut runtime), 4);

    let dir = tempfile::Builder::new()
        .prefix("vp-")
        .tempdir_in("/sys/fs/bpf")
        .unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let store = pins::Store::open(dir.path()).unwrap();
    assert!(pins::Store::open(dir.path()).is_err());
    store.sync(&runtime).unwrap();
    let entries = || fs::read_dir(dir.path()).unwrap().count();
    assert_eq!(entries(), 4);
    store.cleanup(Some("another-owner")).unwrap();
    assert_eq!(entries(), 4);
    let foreign = dir.path().join("foreign");
    fs::create_dir(&foreign).unwrap();
    assert!(store.cleanup(None).is_err());
    assert_eq!(entries(), 5);
    fs::remove_dir(foreign).unwrap();
    let link = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.file_name().unwrap().to_string_lossy().contains("_link_"))
        .unwrap();
    let wrong = link.with_file_name(format!(
        "{}_0",
        link.file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .rsplit_once('_')
            .unwrap()
            .0
    ));
    fs::rename(&link, &wrong).unwrap();
    assert!(store.cleanup(Some(&runtime.id)).is_err());
    assert_eq!(entries(), 4);
    fs::rename(wrong, link).unwrap();
    drop(runtime);
    drop(store);
    let _restarted = pins::Store::open(dir.path()).unwrap();
    assert_eq!(entries(), 0);
}
