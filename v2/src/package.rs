//! A package: one CVE, with its version and its patches. At run time it also holds the
//! assignments of the patches the policy selected.
//!
//! On disk a package is a directory named after its ID:
//!
//! ```text
//! <storage>/vp/CVE-2024-2961/
//! ├── manifest.yaml
//! └── artifacts/
//! ```

use crate::assignment::Assignment;
use crate::host;
use crate::patch::Patch;
use anyhow::{bail, ensure, Context, Result};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

pub const API_VERSION: &str = "vp/v2";
pub const KIND: &str = "Package";

/// The manifest fields are the shape of `manifest.yaml`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Package {
    /// `vp/v2`.
    #[serde(rename = "apiVersion")]
    pub api_version: String,
    /// `Package`.
    pub kind: String,
    /// The CVE ID, for example `CVE-2024-2961`.
    pub id: String,
    pub version: String,
    pub summary: String,
    /// The mitigations of this CVE, in the author's order of preference.
    pub patches: Vec<Patch>,
    /// One assignment for each patch the policy selected, by patch name.
    /// Run-time state: never read from the manifest.
    #[serde(skip)]
    pub assignments: BTreeMap<String, Assignment>,
}

impl Package {
    /// A package the policy names whose manifest has not been read. It holds assignments only.
    pub fn unread(id: &str) -> Self {
        Self {
            api_version: String::new(),
            kind: String::new(),
            id: id.to_owned(),
            version: String::new(),
            summary: String::new(),
            patches: Vec::new(),
            assignments: BTreeMap::new(),
        }
    }

    /// The path on disk of one of this package's files. `relative` is a path from the manifest.
    pub fn artifact_file(&self, vp_dir: &Path, relative: &str) -> Result<PathBuf> {
        artifact_path(&vp_dir.join(&self.id), relative)
    }

    /// Read one of this package's files. `relative` is a path from the manifest.
    pub fn read_artifact(&self, vp_dir: &Path, relative: &str) -> Result<Vec<u8>> {
        let path = self.artifact_file(vp_dir, relative)?;
        fs::read(&path).with_context(|| format!("read {}", path.display()))
    }

    fn validate(&self, id: &str, dir: &Path) -> Result<()> {
        ensure!(
            self.api_version == API_VERSION && self.kind == KIND,
            "expected apiVersion {API_VERSION} and kind {KIND}, found {} and {}",
            self.api_version,
            self.kind
        );
        ensure!(
            self.id == id,
            "the manifest is for {}, not {id}",
            self.id
        );
        ensure!(!self.version.trim().is_empty(), "empty version");
        ensure!(!self.patches.is_empty(), "the package has no patch");
        let mut patches = BTreeSet::new();
        for patch in &self.patches {
            let name = &patch.name;
            ensure!(is_name(name), "invalid patch name {name:?}");
            ensure!(patches.insert(name), "patch {name} is defined twice");
            ensure!(!patch.variants.is_empty(), "patch {name} has no variant");
            if let Some(monitor) = &patch.artifacts.monitor {
                artifact_path(dir, monitor).with_context(|| format!("patch {name}"))?;
            }
            let mut variants = BTreeSet::new();
            for variant in &patch.variants {
                let label = format!("patch {name}, variant {}", variant.name);
                ensure!(
                    is_name(&variant.name),
                    "patch {name}: invalid variant name {:?}",
                    variant.name
                );
                ensure!(variants.insert(&variant.name), "{label} is defined twice");
                // The agent answers the host facts, and knows every one of them. A worker
                // answers only the facts of its own namespace.
                let namespace = format!("{}.", variant.worker.name());
                for (fact, required) in variant.when.iter().flatten() {
                    if host::is_fact(fact) {
                        host::validate(fact, required).with_context(|| label.clone())?;
                        continue;
                    }
                    ensure!(
                        fact.len() > namespace.len() && fact.starts_with(&namespace),
                        "{label}: fact {fact} is not a {} fact",
                        variant.worker.name()
                    );
                }
                artifact_path(dir, &variant.artifacts.enforce).with_context(|| label.clone())?;
                match &variant.artifacts.monitor {
                    Some(monitor) => {
                        artifact_path(dir, monitor).with_context(|| label.clone())?;
                    }
                    None => ensure!(
                        patch.artifacts.monitor.is_some(),
                        "{label} has no monitor file and the patch has no default"
                    ),
                }
            }
        }
        Ok(())
    }
}

/// Read and validate the package `id` under `vp_dir`. The result has no assignments.
///
/// A valid package names existing files for every variant in both modes, and each variant's
/// facts are host facts the agent knows or belong to its own worker.
pub fn load(vp_dir: &Path, id: &str) -> Result<Package> {
    // The ID comes from the policy and becomes a directory name.
    ensure!(is_cve_id(id), "invalid package ID {id:?}, expected CVE-YYYY-NNNN");
    let dir = vp_dir.join(id);
    let manifest = dir.join("manifest.yaml");
    let text =
        fs::read_to_string(&manifest).with_context(|| format!("read {}", manifest.display()))?;
    let package: Package = serde_yaml_ng::from_str(&text)
        .with_context(|| format!("invalid manifest {}", manifest.display()))?;
    package
        .validate(id, &dir)
        .with_context(|| format!("invalid manifest {}", manifest.display()))?;
    Ok(package)
}

fn is_cve_id(id: &str) -> bool {
    let Some((year, number)) = id.strip_prefix("CVE-").and_then(|rest| rest.split_once('-'))
    else {
        return false;
    };
    year.len() == 4
        && number.len() >= 4
        && year
            .bytes()
            .chain(number.bytes())
            .all(|b| b.is_ascii_digit())
}

/// Patch and variant names become part of an instance name: lowercase letters, digits, hyphens.
fn is_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The regular file `relative` inside the package directory `dir`. Paths that leave the
/// directory and symlinks are refused.
fn artifact_path(dir: &Path, relative: &str) -> Result<PathBuf> {
    let mut path = dir.to_owned();
    for component in Path::new(relative).components() {
        let Component::Normal(part) = component else {
            bail!("invalid file path {relative:?}");
        };
        path.push(part);
        ensure!(!path.is_symlink(), "symlink in file path {relative:?}");
    }
    ensure!(path.is_file(), "missing file {relative:?}");
    Ok(path)
}
