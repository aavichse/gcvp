//! Shared helpers for the integration tests.
//!
//! In the agent, `da_rust_log_emit` and `da_rust_log_debug_enabled` come from C. Each test binary links these stand-ins instead; they record every log
//! line so tests can assert on what the Rust side logged.

#![allow(dead_code)] // each test binary uses a different subset

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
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

/// The VP thread is process-global: tests that start/stop it must hold this lock.
pub fn lifecycle_lock() -> MutexGuard<'static, ()> {
    static LIFECYCLE: Mutex<()> = Mutex::new(());
    lock(&LIFECYCLE)
}

/// A fresh, empty directory for one test.
pub fn temp_dir(label: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(std::process::id().to_string())
        .join(format!("{label}-{}", NEXT.fetch_add(1, Ordering::Relaxed)));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Write the package directory `<vp_dir>/<id>`: its manifest and its files.
pub fn write_package(vp_dir: &Path, id: &str, manifest: &str, files: &[(&str, &str)]) {
    let dir = vp_dir.join(id);
    std::fs::create_dir_all(dir.join("artifacts")).unwrap();
    std::fs::write(dir.join("manifest.yaml"), manifest).unwrap();
    for (path, content) in files {
        std::fs::write(dir.join(path), content).unwrap();
    }
}

pub const GCONV: &str = "CVE-2024-2961";
pub const GCONV_PATCH: &str = "block-gconv-module";

/// The manifest of section 1.2 of docs/design.md.
pub const GCONV_MANIFEST: &str = "\
apiVersion: vp/v2
kind: Package
id: CVE-2024-2961
version: 2.0.0
summary: glibc iconv ISO-2022-CN-EXT overflow
patches:
  - name: block-gconv-module
    summary: Fail calls into the ISO-2022-CN-EXT conversion module
    impact: Conversions to ISO-2022-CN-EXT stop working
    artifacts:
      monitor: artifacts/observe-gconv.yaml
    variants:
      - name: override
        worker: tetragon
        when: {tetragon.uprobe_regs_change: true}
        artifacts:
          enforce: artifacts/override-gconv.yaml
      - name: kill
        worker: tetragon
        artifacts:
          enforce: artifacts/deny-gconv.yaml
";

/// The content only has to differ from file to file.
pub const GCONV_FILES: &[(&str, &str)] = &[
    ("artifacts/observe-gconv.yaml", "observe"),
    ("artifacts/override-gconv.yaml", "override"),
    ("artifacts/deny-gconv.yaml", "kill"),
];
