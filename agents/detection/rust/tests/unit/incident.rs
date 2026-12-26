use super::*;

#[test]
fn handlers_share_one_bounded_history_of_outgoing_incidents() {
    let reporter = Reporter::default();
    let second_handler = reporter.clone();
    for n in 0..=HISTORY {
        let (worker, sink) = if n % 2 == 0 {
            ("ebpf", &second_handler)
        } else {
            ("tetragon", &reporter)
        };
        let target = Target {
            instance_id: format!("instance-{n}"),
            package_id: "CVE-2024-1234".into(),
            patch_id: format!("CVE-2024-1234-{worker}"),
            version: "1".into(),
            worker: worker.into(),
            monitoring: false,
        };
        sink.report(
            &target,
            Enforcement {
                timestamp_unix_ms: n as u64,
                action: Action::Override,
                process: None,
                parent: None,
                extended_info: json!({"source":worker}),
            },
        );
    }
    let dump = reporter.dump();
    let entries = dump["incidents"].as_array().unwrap();
    assert_eq!(entries.len(), HISTORY);
    assert_eq!(entries.last().unwrap()["data"]["timestamp_unix_ms"], 1);
    for (entry, worker) in entries.iter().zip(["ebpf", "tetragon"]) {
        assert_eq!(entry["event"], "vp-incident");
        assert_eq!(entry["data"]["worker"], worker);
        assert_eq!(entry["data"]["action"], "override");
        assert_eq!(entry["data"]["extended_info"]["source"], worker);
    }
}
