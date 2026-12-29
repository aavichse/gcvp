//! The policy format: what `parse` accepts and rejects, and what `apply` logs.

mod common;

use darust::policy::{apply, parse, Mode, PatchSelection};

fn rejected(json: &str) -> String {
    format!("{:#}", parse(json).expect_err(json))
}

#[test]
fn the_example_policy_file_is_valid() {
    let policy = parse(include_str!("../policy-example.json")).unwrap();
    assert!(!policy.packages.is_empty());
}

#[test]
fn a_patch_entry_has_a_mode_and_an_optional_variant() {
    let policy = parse(
        r#"{
            "revision": 45,
            "packages": {
                "CVE-2024-0582": {
                    "block-pbuf-ring": { "mode": "enforce" },
                    "block-io-uring": { "mode": "monitor" }
                },
                "CVE-2024-2961": {
                    "block-gconv-module": { "mode": "enforce", "variant": "kill" }
                }
            }
        }"#,
    )
    .unwrap();

    assert_eq!(policy.revision, 45);
    assert_eq!(policy.packages.len(), 2);
    let io_uring = &policy.packages["CVE-2024-0582"];
    assert_eq!(
        io_uring["block-pbuf-ring"],
        PatchSelection {
            mode: Mode::Enforce,
            variant: None
        }
    );
    assert_eq!(io_uring["block-io-uring"].mode, Mode::Monitor);
    assert_eq!(
        policy.packages["CVE-2024-2961"]["block-gconv-module"],
        PatchSelection {
            mode: Mode::Enforce,
            variant: Some("kill".into())
        }
    );
}

#[test]
fn a_policy_without_packages_is_valid() {
    let policy = parse(r#"{"revision": 2, "packages": {}}"#).unwrap();
    assert!(policy.packages.is_empty());
}

#[test]
fn malformed_policies_are_rejected() {
    for json in [
        "",
        "{",
        "[]",
        r#"{"packages": {}}"#,
        r#"{"revision": 1}"#,
        r#"{"revision": -1, "packages": {}}"#,
        r#"{"revision": 1, "packages": {}, "extra": true}"#,
        // The short string form is not part of the format.
        r#"{"revision": 1, "packages": {"CVE-1": {"p": "monitor"}}}"#,
        r#"{"revision": 1, "packages": {"CVE-1": {"p": {}}}}"#,
        r#"{"revision": 1, "packages": {"CVE-1": {"p": {"mode": "block"}}}}"#,
        r#"{"revision": 1, "packages": {"CVE-1": {"p": {"mode": "Monitor"}}}}"#,
        r#"{"revision": 1, "packages": {"CVE-1": {"p": {"mode": "monitor", "extra": 1}}}}"#,
    ] {
        assert!(rejected(json).starts_with("invalid policy"), "{json}");
    }
}

#[test]
fn incomplete_policies_are_rejected_with_the_reason() {
    assert!(rejected(r#"{"revision": 1, "packages": {"CVE-1": {}}}"#)
        .contains("package CVE-1 lists no patch"));
    assert!(
        rejected(r#"{"revision": 1, "packages": {"": {"p": {"mode": "monitor"}}}}"#)
            .contains("empty package ID")
    );
    assert!(
        rejected(r#"{"revision": 1, "packages": {"CVE-1": {" ": {"mode": "monitor"}}}}"#)
            .contains("empty patch name in CVE-1")
    );
    assert!(rejected(
        r#"{"revision": 1, "packages": {"CVE-1": {"p": {"mode": "monitor", "variant": ""}}}}"#
    )
    .contains("empty variant name for CVE-1/p"));
}

#[test]
fn apply_accepts_the_policy_and_logs_each_patch() {
    common::init_logging();
    let policy = parse(
        r#"{
            "revision": 9001,
            "packages": {
                "CVE-2024-2961": {
                    "block-gconv-module": { "mode": "monitor" },
                    "other-patch": { "mode": "enforce", "variant": "kill" }
                }
            }
        }"#,
    )
    .unwrap();

    apply(policy).unwrap();

    let lines: Vec<_> = common::logged("policy revision 9001")
        .into_iter()
        .map(|entry| entry.line)
        .collect();
    assert_eq!(
        lines,
        [
            "[vp] [darust::policy] policy revision 9001: accepted, 1 package(s)",
            "[vp] [darust::policy] policy revision 9001: CVE-2024-2961/block-gconv-module mode=monitor variant=agent",
            "[vp] [darust::policy] policy revision 9001: CVE-2024-2961/other-patch mode=enforce variant=kill",
        ]
    );
}
