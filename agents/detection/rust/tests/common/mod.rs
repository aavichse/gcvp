//! Shared helpers for the integration tests.
//!
//! In the agent, `da_rust_log_emit` and `da_rust_log_debug_enabled` come from C
//! (framework/da_rust.c). Each test binary links these stand-ins instead; they record every log
//! line so tests can assert on what the Rust side logged.

#![allow(dead_code)] // each test binary uses a different subset

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, Once};

/// One line emitted through the log bridge, as the agent logger receives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogLine {
    pub level: c_int,
    pub line: String,
}

static LOGS: Mutex<Vec<LogLine>> = Mutex::new(Vec::new());

fn lock<T>(mutex: &'static Mutex<T>) -> MutexGuard<'static, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn to_string(ptr: *const c_char) -> String {
    if ptr.is_null() {
        return String::new();
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned()
}

#[no_mangle]
pub extern "C" fn da_rust_log_emit(level: c_int, line: *const c_char) {
    lock(&LOGS).push(LogLine {
        level,
        line: to_string(line),
    });
}

#[no_mangle]
pub extern "C" fn da_rust_log_debug_enabled() -> bool {
    true
}

pub fn test_storage() -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(std::process::id().to_string())
        .join("storage")
}

/// Install the log bridge once per test binary (the `log` crate allows only one logger).
pub fn init_logging() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let path = CString::new(test_storage().as_os_str().as_bytes()).unwrap();
        assert!(
            unsafe { darust::da_rust_init(path.as_ptr()) },
            "da_rust_init failed"
        )
    });
}

/// Lines logged so far that contain `needle`. Tests run in parallel and share the log, so look
/// for text unique to the test.
pub fn logged(needle: &str) -> Vec<LogLine> {
    lock(&LOGS)
        .iter()
        .filter(|entry| entry.line.contains(needle))
        .cloned()
        .collect()
}

/// The POC worker is process-global: tests that start/stop it must hold this lock.
pub fn lifecycle_lock() -> MutexGuard<'static, ()> {
    static LIFECYCLE: Mutex<()> = Mutex::new(());
    lock(&LIFECYCLE)
}
