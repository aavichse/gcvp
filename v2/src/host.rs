//! The host: what the agent reads about the machine it runs on, and the host facts a
//! variant's `when` may require of it.
//!
//! | Fact                  | Read from                         | Value             |
//! |-----------------------|-----------------------------------|-------------------|
//! | `host.kernel`         | `uname`, the release              | version condition |
//! | `host.arch`           | `uname`, the machine              | name              |
//! | `host.distro`         | os-release: `ID` and `ID_LIKE`    | name              |
//! | `host.distro_version` | os-release: `VERSION_ID`          | version condition |
//!
//! A value may be a list, and the fact then holds when any entry does. A version condition
//! is one or more bounds separated by spaces, as `>=5.15 <6.8`, and every bound must hold.
//!
//! The agent answers these facts itself. A worker never sees them.

use crate::patch::FactValue;
use anyhow::{bail, ensure, Context, Result};
use std::cmp::Ordering;
use std::ffi::CStr;
use std::fs;
use std::io;
use std::mem::MaybeUninit;

/// Every host fact starts with this.
pub const NAMESPACE: &str = "host.";
pub const KERNEL: &str = "host.kernel";
pub const ARCH: &str = "host.arch";
pub const DISTRO: &str = "host.distro";
pub const DISTRO_VERSION: &str = "host.distro_version";

/// Where the distribution describes itself, and where to look when the first is missing.
const OS_RELEASE: [&str; 2] = ["/etc/os-release", "/usr/lib/os-release"];

/// What the agent read about the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Host {
    /// The kernel release, as `uname` gives it: `6.17.0-1033-oem`.
    pub kernel: String,
    /// The machine, as `uname` gives it: `x86_64`, `aarch64`.
    pub arch: String,
    /// `ID` of os-release, then the entries of `ID_LIKE`: `ubuntu`, `debian`.
    pub distro: Vec<String>,
    /// `VERSION_ID` of os-release. None when the host has none, as a rolling distribution.
    pub distro_version: Option<String>,
}

/// Whether `fact` is a host fact, by its name.
pub fn is_fact(fact: &str) -> bool {
    fact.starts_with(NAMESPACE)
}

/// Check that `fact` is a host fact the agent knows and that `required` has its shape.
pub fn validate(fact: &str, required: &FactValue) -> Result<()> {
    for value in required.alternatives() {
        let FactValue::Text(text) = value else {
            bail!("{fact} takes text, in quotes when it is a version");
        };
        match fact {
            KERNEL | DISTRO_VERSION => {
                condition(text).with_context(|| format!("{fact}: {text:?}"))?;
            }
            ARCH | DISTRO => ensure!(is_name(text), "{fact}: invalid name {text:?}"),
            _ => bail!("{fact} is not a host fact the agent knows"),
        }
    }
    Ok(())
}

impl Host {
    /// Read the host the agent runs on.
    pub fn read() -> Result<Self> {
        let (kernel, arch) = uname()?;
        let os_release = match fs::read_to_string(OS_RELEASE[0]) {
            Ok(text) => text,
            Err(err) => fs::read_to_string(OS_RELEASE[1])
                // The first file is the one the host is expected to have.
                .map_err(|_| err)
                .with_context(|| format!("read {}", OS_RELEASE[0]))?,
        };
        Ok(Self::from_os_release(kernel, arch, &os_release))
    }

    /// The host with this kernel release and machine, and the content of its os-release file.
    pub fn from_os_release(kernel: String, arch: String, os_release: &str) -> Self {
        let mut id = None;
        let mut like = Vec::new();
        let mut distro_version = None;
        for line in os_release.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let value = unquote(value.trim());
            match key.trim() {
                "ID" => id = Some(value.to_owned()),
                "ID_LIKE" => like = value.split_whitespace().map(str::to_owned).collect(),
                "VERSION_ID" => distro_version = Some(value.to_owned()),
                _ => {}
            }
        }
        // The os-release specification: a host that does not set `ID` is `linux`.
        let id = id.filter(|id| !id.is_empty()).unwrap_or_else(|| "linux".to_owned());
        let mut distro = vec![id];
        distro.extend(like);
        Self {
            kernel,
            arch,
            distro,
            distro_version: distro_version.filter(|version| !version.is_empty()),
        }
    }

    /// Whether the host fact `fact` has the value `required`. An error means the question
    /// cannot be answered, which is not a "no".
    pub fn holds(&self, fact: &str, required: &FactValue) -> Result<bool> {
        validate(fact, required)?;
        for value in required.alternatives() {
            let FactValue::Text(text) = value else {
                continue;
            };
            let holds = match fact {
                KERNEL => {
                    let kernel = numbers(&self.kernel);
                    ensure!(
                        !kernel.is_empty(),
                        "the kernel release {:?} has no version number",
                        self.kernel
                    );
                    within(&kernel, &condition(text)?)
                }
                ARCH => self.arch == *text,
                DISTRO => self.distro.contains(text),
                // A host without a version number holds no version condition.
                DISTRO_VERSION => match self.distro_version.as_deref().map(numbers) {
                    Some(version) if !version.is_empty() => within(&version, &condition(text)?),
                    _ => false,
                },
                _ => bail!("{fact} is not a host fact the agent knows"),
            };
            if holds {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// The kernel release and the machine, as `uname` gives them.
fn uname() -> Result<(String, String)> {
    let mut name = MaybeUninit::<libc::utsname>::uninit();
    // SAFETY: `uname` fills the buffer it is given, and the buffer is read only after it
    // succeeded.
    let name = unsafe {
        if libc::uname(name.as_mut_ptr()) != 0 {
            return Err(io::Error::last_os_error()).context("uname");
        }
        name.assume_init()
    };
    // SAFETY: the kernel ends each field of `utsname` with a NUL.
    let text = |field: &[libc::c_char]| unsafe {
        CStr::from_ptr(field.as_ptr()).to_string_lossy().into_owned()
    };
    Ok((text(&name.release), text(&name.machine)))
}

/// A value of os-release without the quotes around it.
fn unquote(value: &str) -> &str {
    for quote in ['"', '\''] {
        if let Some(inner) = value
            .strip_prefix(quote)
            .and_then(|rest| rest.strip_suffix(quote))
        {
            return inner;
        }
    }
    value
}

/// Names of machines and distributions: lowercase letters, digits, `.`, `_` and `-`.
fn is_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

/// One bound of a version condition: an operator and the version it compares with.
struct Bound {
    /// The orderings of the host's version, against this bound's, that satisfy it.
    accepts: &'static [Ordering],
    version: Vec<u64>,
}

/// Parse a version condition: one or more bounds separated by spaces. A bound without an
/// operator means `=`.
fn condition(text: &str) -> Result<Vec<Bound>> {
    use Ordering::{Equal, Greater, Less};
    const OPERATORS: [(&str, &[Ordering]); 5] = [
        (">=", &[Greater, Equal]),
        ("<=", &[Less, Equal]),
        (">", &[Greater]),
        ("<", &[Less]),
        ("=", &[Equal]),
    ];
    let bounds = text
        .split_whitespace()
        .map(|bound| {
            let (accepts, version) = OPERATORS
                .iter()
                .find_map(|(operator, accepts)| Some((*accepts, bound.strip_prefix(operator)?)))
                .unwrap_or((&[Equal] as &[Ordering], bound));
            let version = version
                .split('.')
                .map(|part| -> Result<u64> {
                    ensure!(
                        !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()),
                        "invalid version in {bound:?}"
                    );
                    part.parse::<u64>().with_context(|| format!("invalid version in {bound:?}"))
                })
                .collect::<Result<Vec<u64>>>()?;
            Ok(Bound { accepts, version })
        })
        .collect::<Result<Vec<Bound>>>()?;
    ensure!(!bounds.is_empty(), "an empty version condition");
    Ok(bounds)
}

/// The numbers a version starts with: `6.17.0-1033-oem` is 6, 17, 0. What follows them is
/// ignored. Empty when it does not start with a number.
fn numbers(version: &str) -> Vec<u64> {
    let mut numbers = Vec::new();
    for part in version.split('.') {
        let digits = part.bytes().take_while(u8::is_ascii_digit).count();
        match part[..digits].parse() {
            Ok(number) => numbers.push(number),
            Err(_) => break,
        }
        // `0-1033-oem`: the numbers end here.
        if digits < part.len() {
            break;
        }
    }
    numbers
}

/// Whether `version` satisfies every bound. Each bound is compared as far as it is written:
/// `=6.8` holds for 6.8.0 and for 6.8.12.
fn within(version: &[u64], bounds: &[Bound]) -> bool {
    bounds.iter().all(|bound| {
        let written = bound.version.len();
        let compared = version
            .iter()
            .copied()
            .chain(std::iter::repeat(0))
            .take(written)
            .cmp(bound.version.iter().copied());
        bound.accepts.contains(&compared)
    })
}
