//! The host facts: what the agent reads about the host, and how a variant's `when` is
//! compared with it.

use darust::host::{validate, Host, ARCH, DISTRO, DISTRO_VERSION, KERNEL};
use darust::patch::FactValue;

const UBUNTU: &str = "\
PRETTY_NAME=\"Ubuntu 24.04.3 LTS\"
NAME=\"Ubuntu\"
VERSION_ID=\"24.04\"
VERSION_CODENAME=noble
ID=ubuntu
ID_LIKE=debian
";

const ROCKY: &str = "\
NAME=\"Rocky Linux\"
VERSION=\"9.4 (Blue Onyx)\"
ID=\"rocky\"
ID_LIKE=\"rhel centos fedora\"
VERSION_ID='9.4'
";

/// A rolling distribution: no `VERSION_ID`.
const ARCH_LINUX: &str = "NAME=\"Arch Linux\"\nID=arch\nBUILD_ID=rolling\n";

fn host(kernel: &str, arch: &str, os_release: &str) -> Host {
    Host::from_os_release(kernel.into(), arch.into(), os_release)
}

fn ubuntu() -> Host {
    host("6.17.0-1033-oem", "x86_64", UBUNTU)
}

fn text(value: &str) -> FactValue {
    FactValue::Text(value.into())
}

fn any_of(values: &[&str]) -> FactValue {
    FactValue::AnyOf(values.iter().map(|value| text(value)).collect())
}

#[test]
fn the_host_is_read_from_os_release() {
    let ubuntu = ubuntu();
    assert_eq!(ubuntu.kernel, "6.17.0-1033-oem");
    assert_eq!(ubuntu.arch, "x86_64");
    assert_eq!(ubuntu.distro, ["ubuntu", "debian"]);
    assert_eq!(ubuntu.distro_version.as_deref(), Some("24.04"));

    // Quotes of either kind are removed, and `ID_LIKE` lists several.
    let rocky = host("5.14.0-427.el9.x86_64", "x86_64", ROCKY);
    assert_eq!(rocky.distro, ["rocky", "rhel", "centos", "fedora"]);
    assert_eq!(rocky.distro_version.as_deref(), Some("9.4"));

    let arch = host("6.9.1-arch1-1", "x86_64", ARCH_LINUX);
    assert_eq!(arch.distro, ["arch"]);
    assert_eq!(arch.distro_version, None);

    // The os-release specification: a host that does not set `ID` is `linux`.
    let unnamed = host("6.1.0", "aarch64", "# a comment\n\nNAME=Custom\nVERSION_ID=\"\"\n");
    assert_eq!(unnamed.distro, ["linux"]);
    assert_eq!(unnamed.distro_version, None);
}

#[test]
fn the_machine_the_tests_run_on_can_be_read() {
    let host = Host::read().unwrap();
    assert!(host.kernel.starts_with(|c: char| c.is_ascii_digit()), "{host:?}");
    assert!(!host.arch.is_empty() && !host.distro.is_empty(), "{host:?}");
    // It answers a question about itself.
    assert!(host.holds(KERNEL, &text(">=2")).unwrap());
    assert!(host.holds(ARCH, &text(&host.arch)).unwrap());
    assert!(host.holds(DISTRO, &text(&host.distro[0])).unwrap());
}

#[test]
fn a_version_is_compared_as_far_as_the_bound_is_written() {
    // The kernel 6.8.12, with what follows the numbers ignored.
    let host = host("6.8.12-45-generic", "x86_64", UBUNTU);
    for (condition, holds) in [
        ("=6.8", true),
        ("6.8", true),
        ("=6", true),
        ("=6.8.12", true),
        ("=6.8.0", false),
        ("=6.8.12.0", true),
        ("=6.9", false),
        (">=6.8", true),
        (">=6.8.12", true),
        (">=6.8.13", false),
        (">=5.15", true),
        (">=7", false),
        (">6.8", false),
        (">6.8.11", true),
        (">6.7", true),
        (">6", false),
        (">5", true),
        ("<=6.8", true),
        ("<=6.8.11", false),
        ("<=6", true),
        ("<6.8", false),
        ("<6.9", true),
        ("<6.8.13", true),
        ("<6.8.12", false),
        ("<7", true),
        // Numbers, not text: 6.10 is after 6.8.
        ("<6.10", true),
        (">=6.10", false),
        // Every bound must hold.
        (">=5.15 <6.9", true),
        (">=5.15 <6.8", false),
        (">=6.9 <7", false),
        ("  >=6.8   <=6.8  ", true),
    ] {
        assert_eq!(host.holds(KERNEL, &text(condition)).unwrap(), holds, "{condition}");
    }
}

#[test]
fn a_distro_matches_its_own_name_and_the_ones_it_is_like() {
    let ubuntu = ubuntu();
    assert!(ubuntu.holds(DISTRO, &text("ubuntu")).unwrap());
    assert!(ubuntu.holds(DISTRO, &text("debian")).unwrap(), "Ubuntu is like Debian");
    assert!(!ubuntu.holds(DISTRO, &text("rhel")).unwrap());

    // Debian is not like Ubuntu.
    let debian = host("6.1.0-18-amd64", "x86_64", "ID=debian\nVERSION_ID=\"12\"\n");
    assert!(debian.holds(DISTRO, &text("debian")).unwrap());
    assert!(!debian.holds(DISTRO, &text("ubuntu")).unwrap());

    let rocky = host("5.14.0-427.el9.x86_64", "x86_64", ROCKY);
    assert!(rocky.holds(DISTRO, &text("rhel")).unwrap());
    assert!(rocky.holds(DISTRO, &text("rocky")).unwrap());
    assert!(!rocky.holds(DISTRO, &text("debian")).unwrap());
}

#[test]
fn a_distro_version_is_compared_like_a_kernel_version() {
    let ubuntu = ubuntu();
    assert!(ubuntu.holds(DISTRO_VERSION, &text(">=22.04")).unwrap());
    assert!(ubuntu.holds(DISTRO_VERSION, &text("24.04")).unwrap());
    assert!(ubuntu.holds(DISTRO_VERSION, &text("=24")).unwrap());
    assert!(!ubuntu.holds(DISTRO_VERSION, &text("<24.04")).unwrap());

    // `=9` is every Rocky 9.
    let rocky = host("5.14.0-427.el9.x86_64", "x86_64", ROCKY);
    assert!(rocky.holds(DISTRO_VERSION, &text("=9")).unwrap());
    assert!(rocky.holds(DISTRO_VERSION, &text(">=8 <10")).unwrap());
    assert!(!rocky.holds(DISTRO_VERSION, &text(">=9.5")).unwrap());

    // A host shorter than the bound counts as zero where it stops.
    let debian = host("6.1.0-18-amd64", "x86_64", "ID=debian\nVERSION_ID=\"12\"\n");
    assert!(debian.holds(DISTRO_VERSION, &text("=12.0")).unwrap());
    assert!(!debian.holds(DISTRO_VERSION, &text(">=12.1")).unwrap());
}

#[test]
fn a_host_without_a_version_holds_no_version_condition() {
    let arch = host("6.9.1-arch1-1", "x86_64", ARCH_LINUX);
    for condition in [">=1", "<1000", "=0"] {
        assert!(!arch.holds(DISTRO_VERSION, &text(condition)).unwrap(), "{condition}");
    }
    // A version that is not a number is no version either.
    let named = host("6.9.1", "x86_64", "ID=custom\nVERSION_ID=rolling\n");
    assert!(!named.holds(DISTRO_VERSION, &text(">=1")).unwrap());
    // Its other facts are answered as on any host.
    assert!(arch.holds(DISTRO, &text("arch")).unwrap());
    assert!(arch.holds(KERNEL, &text(">=6.9")).unwrap());
}

#[test]
fn a_list_holds_when_any_entry_does() {
    let ubuntu = ubuntu();
    assert!(ubuntu.holds(ARCH, &text("x86_64")).unwrap());
    assert!(!ubuntu.holds(ARCH, &text("aarch64")).unwrap());
    assert!(ubuntu.holds(ARCH, &any_of(&["aarch64", "x86_64"])).unwrap());
    assert!(!ubuntu.holds(ARCH, &any_of(&["aarch64", "riscv64"])).unwrap());
    assert!(ubuntu.holds(DISTRO, &any_of(&["rhel", "debian"])).unwrap());
    assert!(!ubuntu.holds(DISTRO, &any_of(&["rhel", "fedora"])).unwrap());
    // Two ranges of kernels, with a gap between them.
    let ranges = any_of(&[">=5.15 <6.0", ">=6.8"]);
    assert!(ubuntu.holds(KERNEL, &ranges).unwrap());
    assert!(host("5.15.0-100", "x86_64", UBUNTU).holds(KERNEL, &ranges).unwrap());
    assert!(!host("6.5.0-28", "x86_64", UBUNTU).holds(KERNEL, &ranges).unwrap());
}

#[test]
fn a_question_that_cannot_be_answered_is_an_error_not_a_no() {
    let ubuntu = ubuntu();
    for (fact, required) in [
        ("host.libc", text("glibc")),
        (KERNEL, FactValue::Number(6)),
        (KERNEL, text(">=six")),
        (ARCH, FactValue::Bool(true)),
        // One malformed entry spoils the list, even after one that holds.
        (KERNEL, any_of(&[">=6", "~7"])),
    ] {
        assert!(validate(fact, &required).is_err(), "{fact} {required:?}");
        assert!(ubuntu.holds(fact, &required).is_err(), "{fact} {required:?}");
    }
    // A kernel release without a number cannot be compared.
    let odd = host("custom", "x86_64", UBUNTU);
    let error = format!("{:#}", odd.holds(KERNEL, &text(">=5")).unwrap_err());
    assert!(error.contains("has no version number"), "{error}");
}
