//! Optional crash journal on a dedicated, operator-owned bpffs directory.
//! Names bind a boot, revision, runtime and kernel identity. Never adopt an
//! unverified kernel object or treat package input as a pin path.
use super::*;
use libbpf_rs::{libbpf_sys, MapHandle};
use std::{
    ffi::CString,
    fs::{self, File},
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
};

pub(super) struct Store {
    directory: File,
    boot: String,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        ensure!(
            path.is_absolute() && !path.is_symlink(),
            "expected absolute private bpffs directory"
        );
        let directory = File::open(path)?;
        let meta = directory.metadata()?;
        // SAFETY: geteuid takes no arguments. fstatfs receives an initialized
        // descriptor and output storage valid until the syscall completes.
        let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
        ensure!(
            meta.is_dir()
                && meta.uid() == unsafe { libc::geteuid() }
                && meta.mode() & 0o777 == 0o700,
            "expected agent-owned directory with mode 0700"
        );
        if unsafe { libc::fstatfs(directory.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: successful fstatfs initialized the structure.
        ensure!(
            unsafe { stat.assume_init() }.f_type == libc::BPF_FS_MAGIC,
            "pin root is not bpffs"
        );
        directory
            .try_lock()
            .context("lock exclusive eBPF pin directory")?;
        let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?
            .trim()
            .to_owned();
        let store = Self { directory, boot };
        // The previous process no longer owns the lock. Validate the entire
        // namespace before removing stale references and replaying policy.
        store.cleanup(None)?;
        Ok(store)
    }

    fn root(&self) -> PathBuf {
        format!("/proc/self/fd/{}", self.directory.as_raw_fd()).into()
    }

    fn name(&self, ctx: &Runtime, kind: &str, id: u32, program: u32) -> String {
        format!(
            "vp1_{}_{}_{}_{kind}_{id}_{program}",
            self.boot, ctx.spec.fingerprint, ctx.id
        )
    }

    pub fn sync(&self, ctx: &Runtime) -> Result<()> {
        for deployment in ctx.deployments.values() {
            // An array loses its entries when the last userspace reference
            // goes away. Retain the array before pinning its callers.
            for map in deployment
                .object
                .maps()
                .filter(|m| m.map_type() == MapType::ProgArray)
            {
                let id = map.info()?.info.id;
                self.pin(map.as_fd().as_raw_fd(), self.name(ctx, "map", id, 0))?;
            }
            for link in deployment.links() {
                let info = link.info()?;
                self.pin(
                    link.as_fd().as_raw_fd(),
                    self.name(ctx, "link", info.id, info.prog_id),
                )?;
            }
        }
        Ok(())
    }

    fn pin(&self, fd: i32, name: String) -> Result<()> {
        let path = self.root().join(name);
        if !path.try_exists()? {
            let cpath = CString::new(path.as_os_str().as_bytes())?;
            // SAFETY: the borrowed FD and path are valid for this synchronous call.
            if unsafe { libbpf_sys::bpf_obj_pin(fd, cpath.as_ptr()) } != 0 {
                return Err(std::io::Error::last_os_error()).context("pin native resource");
            }
        }
        self.verify(&path).map(|_| ())
    }

    fn verify(&self, path: &Path) -> Result<(String, bool)> {
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .context("invalid pin name")?;
        let parts: Vec<_> = name.split('_').collect();
        let ["vp1", boot, revision, runtime, kind, id, program] = parts.as_slice() else {
            anyhow::bail!("unknown pin {name}")
        };
        ensure!(
            *boot == self.boot
                && revision.len() == 64
                && revision.bytes().all(|b| b.is_ascii_hexdigit())
                && runtime.len() == 36
                && !path.is_symlink(),
            "unverified pin {name}"
        );
        let id = id.parse::<u32>()?;
        let program = program.parse::<u32>()?;
        match *kind {
            "link" => {
                let info = Link::open(path)?.info()?;
                ensure!(
                    info.id == id && info.prog_id == program,
                    "link identity changed for {name}"
                );
            }
            "map" => {
                let map = MapHandle::from_pinned_path(path)?;
                ensure!(
                    program == 0
                        && map.info()?.info.id == id
                        && map.map_type() == MapType::ProgArray,
                    "map identity changed for {name}"
                );
            }
            _ => anyhow::bail!("unknown pin kind"),
        }
        Ok((runtime.to_string(), *kind == "map"))
    }

    pub fn cleanup(&self, owner: Option<&str>) -> Result<()> {
        let mut pins = Vec::new();
        for entry in fs::read_dir(self.root())? {
            let path = entry?.path();
            let (runtime, is_map) = self.verify(&path)?;
            if owner.is_none_or(|expected| expected == runtime) {
                pins.push((is_map, path))
            }
        }
        pins.sort();
        for (_, path) in pins {
            fs::remove_file(path)?;
        }
        Ok(())
    }
}
