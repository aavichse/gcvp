//! VP CJR commands. The caller owns the incoming strings until the command returns.

use std::ffi::{c_char, CStr};
use std::sync::LazyLock;
use tokio::sync::watch;

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct VpPolicy {
    pub packages: Vec<String>,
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
    let entries = if count == 0 {
        &[][..]
    } else if packages.is_null() {
        return false;
    } else {
        unsafe { std::slice::from_raw_parts(packages, count) }
    };

    let mut packages = Vec::with_capacity(count);
    for &entry in entries {
        if entry.is_null() {
            return false;
        }
        let Ok(id) = unsafe { CStr::from_ptr(entry) }.to_str() else {
            return false;
        };
        packages.push(id.to_owned());
    }

    log::info!("Received VP policy: {count} packages");
    for id in &packages {
        log::info!("package={}", id.escape_debug());
    }
    POLICY.send_replace(VpPolicy { packages });
    true
}
