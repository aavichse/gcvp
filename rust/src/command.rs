//! VP CJR commands. The caller owns the incoming strings until the command returns.

use std::collections::BTreeMap;
use std::ffi::{c_char, CStr};
use std::sync::LazyLock;
use tokio::sync::watch;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Monitor,
    Enforce,
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct VpPolicy {
    pub packages: Vec<String>,
    /// Per-package overrides for manifests with separate mode variants.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub modes: BTreeMap<String, Mode>,
}

// Keep the latest complete assignment, even while the worker is busy or starting.
static POLICY: LazyLock<watch::Sender<VpPolicy>> =
    LazyLock::new(|| watch::Sender::new(VpPolicy::default()));

pub(crate) fn subscribe() -> watch::Receiver<VpPolicy> {
    POLICY.subscribe()
}

pub fn current_policy() -> VpPolicy {
    POLICY.borrow().clone()
}

/// Replace the process-local policy. An empty list clears the assignment.
///
/// # Safety
/// For nonzero count, a non-null array must contain `count` readable pointers.
/// Each non-null entry must address a valid C string for the duration of this call.
#[no_mangle]
pub unsafe extern "C" fn da_rust_vp_set_policy(
    packages: *const *const c_char,
    count: usize,
) -> bool {
    // SAFETY: the caller supplies the same package array as the extended API.
    unsafe { da_rust_vp_set_policy_with_modes(packages, std::ptr::null(), count) }
}

/// Replace the entire assignment atomically. 0 = package default, 1 = monitor,
/// 2 = enforce. A null modes pointer uses defaults for the entire assignment.
///
/// # Safety
/// Same string requirements as da_rust_vp_set_policy. A non-null modes
/// pointer must be readable for count bytes.
#[no_mangle]
pub unsafe extern "C" fn da_rust_vp_set_policy_with_modes(
    packages: *const *const c_char,
    modes: *const u8,
    count: usize,
) -> bool {
    let entries = if count == 0 {
        &[][..]
    } else if packages.is_null() {
        return false;
    } else {
        unsafe { std::slice::from_raw_parts(packages, count) }
    };

    let requested = if modes.is_null() {
        None
    } else {
        Some(unsafe { std::slice::from_raw_parts(modes, count) })
    };
    let mut policy = VpPolicy::default();
    let mut seen = BTreeMap::new();
    for (i, &entry) in entries.iter().enumerate() {
        if entry.is_null() {
            return false;
        }
        let Ok(id) = unsafe { CStr::from_ptr(entry) }.to_str() else {
            return false;
        };
        let mode = match requested.map_or(0, |values| values[i]) {
            0 => None,
            1 => Some(Mode::Monitor),
            2 => Some(Mode::Enforce),
            _ => return false,
        };
        if seen.insert(id, mode).is_some_and(|old| old != mode) {
            return false;
        }
        if let Some(value) = mode {
            policy.modes.insert(id.to_owned(), value);
        }
        policy.packages.push(id.to_owned());
    }

    log::info!("Received VP policy: {count} packages");
    for id in &policy.packages {
        log::info!("package={}", id.escape_debug());
    }
    POLICY.send_replace(policy);
    true
}
