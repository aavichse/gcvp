//! The log bridge: `log` macros -> da_rust_log_emit (the agent logger).

mod common;

use darust::{
    format_line, glib_level, G_LOG_LEVEL_CRITICAL, G_LOG_LEVEL_DEBUG, G_LOG_LEVEL_MESSAGE,
    G_LOG_LEVEL_WARNING, LOG_PREFIX,
};
use log::Level;

#[test]
fn maps_log_levels_to_glib() {
    assert_eq!(glib_level(Level::Error), G_LOG_LEVEL_CRITICAL);
    assert_eq!(glib_level(Level::Warn), G_LOG_LEVEL_WARNING);
    assert_eq!(glib_level(Level::Info), G_LOG_LEVEL_MESSAGE);
    assert_eq!(glib_level(Level::Debug), G_LOG_LEVEL_DEBUG);
    assert_eq!(glib_level(Level::Trace), G_LOG_LEVEL_DEBUG);
}

#[test]
fn line_format_is_vp_prefix_then_target_then_message() {
    assert_eq!(LOG_PREFIX, "[vp]");
    assert_eq!(
        format_line("darust::poc", "poc: started"),
        "[vp] [darust::poc] poc: started"
    );
}

#[test]
fn init_keeps_resolved_agent_storage_directory() {
    common::init_logging();
    assert_eq!(darust::pkg_dir(), Some(common::test_storage().as_path()));
}

#[test]
fn init_installs_logger_only_once() {
    common::init_logging();
    assert!(
        !unsafe { darust::da_rust_init(b"/test-agent/storage\0".as_ptr().cast()) },
        "second init must report the logger is already set"
    );
}

#[test]
fn log_lines_reach_the_agent_logger_with_prefix_level_and_target() {
    common::init_logging();
    log::warn!("bridge-check warn line");

    let lines = common::logged("bridge-check warn line");
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0].level, G_LOG_LEVEL_WARNING);
    // The target is the module path of the caller: here, the test crate `logging`.
    assert_eq!(lines[0].line, "[vp] [logging] bridge-check warn line");
}

#[test]
fn interior_nuls_are_replaced() {
    common::init_logging();
    log::info!("nul-check a\0b");

    let lines = common::logged("nul-check");
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0].line, "[vp] [logging] nul-check a?b");
}
