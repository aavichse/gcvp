mod common;

use darust::command::{
    current_policy, da_rust_vp_set_policy, da_rust_vp_set_policy_with_modes, Mode,
};
use std::ffi::CString;
use std::ptr;

#[test]
fn set_policy_copies_replaces_and_clears_packages() {
    common::init_logging();
    assert!(current_policy().packages.is_empty());

    {
        let first = CString::new("CVE-2024-0582").unwrap();
        let second = CString::new("CVE-2021-4034").unwrap();
        let ids = [first.as_ptr(), second.as_ptr()];
        assert!(unsafe { da_rust_vp_set_policy(ids.as_ptr(), ids.len()) });
    }
    assert_eq!(
        current_policy().packages,
        ["CVE-2024-0582", "CVE-2021-4034"]
    );
    assert_eq!(common::logged("Received VP policy: 2 packages").len(), 1);
    assert_eq!(common::logged("package=CVE-2024-0582").len(), 1);
    assert_eq!(common::logged("package=CVE-2021-4034").len(), 1);

    let single = [c"CVE-2024-0582".as_ptr()];
    let modes = [1, 2];
    let ids = [single[0], c"CVE-2022-37434".as_ptr()];
    assert!(unsafe { da_rust_vp_set_policy_with_modes(ids.as_ptr(), modes.as_ptr(), 2) });
    let selected = current_policy();
    assert_eq!(selected.modes["CVE-2024-0582"], Mode::Monitor);
    assert_eq!(selected.modes["CVE-2022-37434"], Mode::Enforce);
    assert!(!unsafe { da_rust_vp_set_policy_with_modes(ids.as_ptr(), [2, 3].as_ptr(), 2) });
    assert!(!unsafe {
        da_rust_vp_set_policy_with_modes([single[0]; 2].as_ptr(), modes.as_ptr(), 2)
    });
    assert_eq!(current_policy().modes, selected.modes);
    assert!(unsafe { da_rust_vp_set_policy(single.as_ptr(), 1) });
    assert!(current_policy().modes.is_empty());
    for bad in [ptr::null(), c"\xff".as_ptr()] {
        let ids = [c"CVE-2021-4034".as_ptr(), bad];
        assert!(!unsafe { da_rust_vp_set_policy(ids.as_ptr(), ids.len()) });
    }
    assert!(!unsafe { da_rust_vp_set_policy(ptr::null(), 1) });
    assert_eq!(current_policy().packages, ["CVE-2024-0582"]);

    assert!(unsafe { da_rust_vp_set_policy(ptr::null(), 0) });
    assert!(current_policy().packages.is_empty());
}
