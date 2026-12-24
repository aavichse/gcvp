mod common;

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;

#[test]
fn init_copies_package_directory_bytes() {
    assert!(darust::pkg_dir().is_none());
    let bytes = b"/local/patch packages/\xff";
    let dir = CString::new(bytes.as_slice()).unwrap();
    assert!(unsafe { darust::da_rust_init(dir.as_ptr()) });
    drop(dir);
    assert_eq!(darust::pkg_dir().unwrap().as_os_str().as_bytes(), bytes);
}
