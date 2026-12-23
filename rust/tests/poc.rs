//! POC thread lifecycle: da_rust_start spawns it, da_rust_stop signals and joins it.

mod common;

use std::fs;
use std::time::{Duration, Instant};

use darust::poc::{self, THREAD_NAME, TICK_INTERVAL};

/// Number of threads in this process with the POC thread's name (Linux /proc).
fn poc_threads() -> usize {
    fs::read_dir("/proc/self/task")
        .expect("read /proc/self/task")
        .filter_map(|task| fs::read_to_string(task.ok()?.path().join("comm")).ok())
        .filter(|comm| comm.trim_end() == THREAD_NAME)
        .count()
}

#[test]
fn start_spawns_named_thread_and_stop_joins_it() {
    let _guard = common::lifecycle_lock();
    common::init_logging();

    assert!(darust::da_rust_start());
    assert!(poc::is_running());
    assert_eq!(poc_threads(), 1);

    let begin = Instant::now();
    darust::da_rust_stop();
    assert!(!poc::is_running());
    assert_eq!(poc_threads(), 0, "stop must join the thread");
    assert!(
        begin.elapsed() < TICK_INTERVAL * 2,
        "stop must not wait much longer than one tick"
    );
    assert!(!common::logged("thread exiting").is_empty());
}

#[test]
fn every_poc_log_line_has_the_vp_prefix() {
    let _guard = common::lifecycle_lock();
    common::init_logging();

    assert!(darust::da_rust_start());
    darust::da_rust_stop();

    let poc_lines = common::logged("[darust::poc]");
    assert!(!poc_lines.is_empty());
    for entry in poc_lines {
        assert!(entry.line.starts_with("[vp] [darust::poc] "), "{entry:?}");
    }
}

#[test]
fn thread_ticks_until_stopped() {
    let _guard = common::lifecycle_lock();
    common::init_logging();
    let ticks_before = common::logged("poc: tick").len();

    assert!(darust::da_rust_start());
    std::thread::sleep(TICK_INTERVAL + Duration::from_millis(200));
    darust::da_rust_stop();

    assert!(
        common::logged("poc: tick").len() >= ticks_before + 2,
        "expected the first tick plus one more"
    );
}

#[test]
fn start_while_running_is_a_noop() {
    let _guard = common::lifecycle_lock();
    common::init_logging();

    assert!(darust::da_rust_start());
    assert!(darust::da_rust_start());
    assert_eq!(poc_threads(), 1);
    darust::da_rust_stop();
    assert!(!poc::is_running());
}

#[test]
fn stop_without_start_and_double_stop_are_safe() {
    let _guard = common::lifecycle_lock();
    common::init_logging();

    darust::da_rust_stop();
    assert!(darust::da_rust_start());
    darust::da_rust_stop();
    darust::da_rust_stop();
    assert!(!poc::is_running());
}

#[test]
fn restart_preserves_vp_directory() {
    let _guard = common::lifecycle_lock();
    common::init_logging();

    assert!(darust::da_rust_start());
    darust::da_rust_stop();
    let marker = common::test_storage().join("vp/existing-package");
    fs::write(&marker, b"package").unwrap();
    assert!(darust::da_rust_start());
    assert!(poc::is_running());
    darust::da_rust_stop();
    assert_eq!(fs::read(marker).unwrap(), b"package");
    assert_eq!(poc_threads(), 0);
}
