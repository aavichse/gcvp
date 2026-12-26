//! Rust side of gc-detection-agent, linked in as the static library `libdarust.a`.
//!
//! C calls the `da_rust_*` entry points declared in `include/da_rust.h`:
//!   da_rust_init(storage)   configure the package directory and install the `log` bridge into the agent logger (call first)
//!   da_rust_start()  start the Rust code (see `poc`)
//!   da_rust_stop()   stop it on agent cleanup
//!
//! Log with `log::info!`, `log::debug!`, `log::warn!`, `log::error!`. Lines go through the agent's
//! logger as `[vp] [darust::<module>] <message>` (see `format_line`), at the matching GLib level.
//!
//! Tests live in `tests/` (Cargo integration tests); `tests/common` stands in for the C side.

use std::ffi::{CStr, CString, OsStr};
use std::os::raw::{c_char, c_int};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use log::{Level, LevelFilter, Log, Metadata, Record};

pub mod command;
mod diagnostics;
#[cfg(feature = "native-ebpf")]
mod ebpf;
pub mod grpc;
mod incident;
mod package;
mod patch;
pub mod poc;
pub mod policy;
pub mod tetragon;
mod tetragon_events;
mod tetragon_handler;

/// GLib log levels (GLogLevelFlags) passed to the agent logger.
pub const G_LOG_LEVEL_CRITICAL: c_int = 1 << 3;
pub const G_LOG_LEVEL_WARNING: c_int = 1 << 4;
pub const G_LOG_LEVEL_MESSAGE: c_int = 1 << 5;
pub const G_LOG_LEVEL_DEBUG: c_int = 1 << 7;

/// Prefix of every log line from the Rust side.
pub const LOG_PREFIX: &str = "[vp]";

// Implemented in C (../main.c); in `cargo test`, by tests/common.
extern "C" {
    fn da_rust_log_emit(level: c_int, line: *const c_char);
    fn da_rust_log_debug_enabled() -> bool;
}

struct GcAgentLogger;

static LOGGER: GcAgentLogger = GcAgentLogger;

impl Log for GcAgentLogger {
    fn enabled(&self, metadata: &Metadata) -> bool {
        // The agent drops debug lines unless it runs verbose; ask first so callers skip building them.
        metadata.level() < Level::Debug || unsafe { da_rust_log_debug_enabled() }
    }

    fn log(&self, record: &Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let line = to_cstring(&format_line(record.target(), &record.args().to_string()));
        unsafe { da_rust_log_emit(glib_level(record.level()), line.as_ptr()) };
    }

    fn flush(&self) {}
}

/// GLib level for a `log` level.
pub fn glib_level(level: Level) -> c_int {
    match level {
        Level::Error => G_LOG_LEVEL_CRITICAL,
        Level::Warn => G_LOG_LEVEL_WARNING,
        Level::Info => G_LOG_LEVEL_MESSAGE,
        Level::Debug | Level::Trace => G_LOG_LEVEL_DEBUG,
    }
}

/// The full log line handed to the agent logger: `[vp] [<target>] <message>`.
pub fn format_line(target: &str, msg: &str) -> String {
    format!("{LOG_PREFIX} [{target}] {msg}")
}

fn to_cstring(s: &str) -> CString {
    // Log text can contain interior NULs, which CString::new rejects.
    CString::new(s.replace('\0', "?")).expect("interior NULs were replaced")
}

static PKG_DIR: OnceLock<PathBuf> = OnceLock::new();

/// Guardicore storage directory used for patch packages.
pub fn pkg_dir() -> Option<&'static Path> {
    PKG_DIR.get().map(PathBuf::as_path)
}

/// Install the log bridge. Returns false if a logger was already installed.
///
/// # Safety
/// A non-null storage pointer must point to a NUL-terminated path valid for this call.
#[no_mangle]
pub unsafe extern "C" fn da_rust_init(storage: *const c_char) -> bool {
    if storage.is_null() {
        return false;
    }
    if let Err(err) = log::set_logger(&LOGGER) {
        eprintln!("{LOG_PREFIX} da_rust_init: failed to install logger: {err}");
        return false;
    }
    let bytes = unsafe { CStr::from_ptr(storage) }.to_bytes();
    PKG_DIR.get_or_init(|| PathBuf::from(OsStr::from_bytes(bytes)));
    log::set_max_level(LevelFilter::Debug);
    log::info!("rust side alive (darust {})", env!("CARGO_PKG_VERSION"));
    true
}

/// Start the Rust code. Returns false on failure; the agent keeps running without it.
#[no_mangle]
pub extern "C" fn da_rust_start() -> bool {
    poc::start()
}

/// Stop the Rust code. Safe to call when it was never started.
#[no_mangle]
pub extern "C" fn da_rust_stop() {
    poc::stop()
}
