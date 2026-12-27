//! Load only explicitly assigned packages from trusted, manually staged storage.
use crate::patch::{HandlerId, PatchSpec};
use anyhow::{bail, ensure, Context, Result};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Component, Path};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PatchPackage {
    #[serde(rename = "apiVersion")]
    api_version: String,
    kind: String,
    metadata: Metadata,
    pub(crate) variants: Vec<Variant>,
}

#[derive(Deserialize)]
struct Metadata {
    id: String,
    version: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Variant {
    pub(crate) name: String,
    pub(crate) worker: String,
    artifact: String,
    #[serde(default, deserialize_with = "deserialize_mode")]
    pub(crate) mode: Option<crate::policy::Mode>,
    #[cfg(feature = "native-ebpf")]
    #[serde(default)]
    attach: Vec<crate::ebpf::Hook>,
    #[cfg(feature = "native-ebpf")]
    #[serde(default)]
    tail_calls: Vec<crate::ebpf::Slot>,
    #[cfg(feature = "native-ebpf")]
    #[serde(default)]
    counters: Vec<String>,
    #[cfg(feature = "native-ebpf")]
    #[serde(default)]
    structures: Vec<crate::ebpf::Field>,
    #[cfg(feature = "native-ebpf")]
    #[serde(default)]
    arch: Option<String>,
    #[serde(default, deserialize_with = "deserialize_when")]
    pub(crate) when: Option<When>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct When {
    #[serde(rename = "tetragon.uprobe_regs_change")]
    pub(crate) uprobe_regs_change: bool,
}

fn deserialize_mode<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<crate::policy::Mode>, D::Error> {
    crate::policy::Mode::deserialize(deserializer).map(Some)
}

fn deserialize_when<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<When>, D::Error> {
    When::deserialize(deserializer).map(Some)
}

fn read_file(root: &Path, relative: &str) -> Result<Vec<u8>> {
    ensure!(!root.is_symlink(), "package directory is a symlink");
    let mut path = root.to_owned();
    for component in Path::new(relative).components() {
        let Component::Normal(part) = component else {
            bail!("invalid package path {relative:?}");
        };
        path.push(part);
        ensure!(!path.is_symlink(), "symlink in package path {relative:?}");
    }
    ensure!(path.is_file(), "missing regular file {}", path.display());
    fs::read(&path).with_context(|| format!("read {}", path.display()))
}

/// Reads and validates the manifest before the manager evaluates any conditions.
pub(crate) fn load(root: &Path, id: &str) -> Result<PatchPackage> {
    let Some((year, number)) = id.strip_prefix("CVE-").and_then(|s| s.split_once('-')) else {
        bail!("expected CVE-YYYY-NNNN");
    };
    ensure!(
        year.len() == 4
            && number.len() >= 4
            && year
                .bytes()
                .chain(number.bytes())
                .all(|b| b.is_ascii_digit()),
        "invalid CVE ID"
    );
    ensure!(!root.is_symlink(), "VP storage directory is a symlink");
    let dir = root.join(id);
    ensure!(
        !dir.is_symlink() && dir.is_dir(),
        "missing or unsafe package directory {}",
        dir.display()
    );
    let package: PatchPackage = serde_yaml_ng::from_slice(&read_file(&dir, "manifest.yaml")?)
        .context("invalid or unsupported manifest")?;
    ensure!(
        package.api_version == "vp/v1alpha1" && package.kind == "PatchPackage",
        "unsupported package format"
    );
    ensure!(
        package.metadata.id == id && !package.metadata.version.trim().is_empty(),
        "invalid package metadata"
    );
    if package.variants.iter().any(|v| v.mode.is_some()) {
        ensure!(
            package
                .variants
                .iter()
                .all(|v| HandlerId::from_name(&v.worker).is_some() && v.mode.is_some()),
            "mode-aware packages require an explicit mode on each eBPF or Tetragon variant"
        );
        ensure!(
            package
                .variants
                .iter()
                .any(|v| v.mode == Some(crate::policy::Mode::Monitor)),
            "mode-aware packages require a monitoring variant"
        );
    }
    Ok(package)
}

pub(crate) fn load_variant(
    root: &Path,
    package: &PatchPackage,
    variant: &Variant,
) -> Result<PatchSpec> {
    ensure!(!root.is_symlink(), "VP storage directory is a symlink");
    let metadata = &package.metadata;
    let id = &metadata.id;
    ensure!(!variant.name.trim().is_empty(), "missing variant name");
    let artifact = read_file(&root.join(id), &variant.artifact)?;
    // Keep the worker handle stable across restarts and independent of runtime UUIDs.
    let digest = Sha256::digest(&artifact);
    let mut hash = Sha256::new();
    for field in [
        b"vp-instance-v1".as_slice(),
        id.as_bytes(),
        metadata.version.as_bytes(),
        variant.name.as_bytes(),
        variant.worker.as_bytes(),
        digest.as_slice(),
    ] {
        hash.update(u32::try_from(field.len())?.to_be_bytes());
        hash.update(field);
    }
    if let Some(mode) = variant.mode {
        hash.update(b"vp-mode-v1");
        hash.update(serde_json::to_vec(&mode)?);
    }
    #[cfg(feature = "native-ebpf")]
    let native = {
        let config = crate::ebpf::Config {
            attach: variant.attach.clone(),
            tail_calls: variant.tail_calls.clone(),
            counters: variant.counters.clone(),
            structures: variant.structures.clone(),
            arch: variant.arch.clone(),
        };
        if config != Default::default() {
            ensure!(
                variant.worker == HandlerId::Ebpf.name(),
                "native options require worker ebpf"
            );
            hash.update(b"ebpf-config-v1");
            hash.update(serde_json::to_vec(&config)?);
        }
        config
    };
    Ok(PatchSpec {
        mode: variant.mode,
        #[cfg(feature = "native-ebpf")]
        native,
        patch_id: format!("{id}-{}", variant.name),
        fingerprint: format!("{:x}", hash.finalize()),
        package_id: id.clone(),
        version: metadata.version.clone(),
        variant: variant.name.clone(),
        worker: HandlerId::from_name(&variant.worker).context("unknown worker")?,
        artifact,
    })
}

#[cfg(test)]
#[path = "../tests/unit/package.rs"]
mod tests;
