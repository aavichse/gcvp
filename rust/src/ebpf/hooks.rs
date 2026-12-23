//! Static adapter dispatch. Only link-backed hooks can be installed.
use super::*;
use libbpf_rs::{libbpf_sys, AsRawLibbpf, ProgramAttachType, ProgramMut, ProgramType};
use std::{ffi::CString, fs::File, os::unix::fs::MetadataExt, path::PathBuf, ptr::NonNull};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Hook {
    pub program: String,
    #[serde(flatten)]
    pub target: Target,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Target {
    Uprobe {
        library: PathBuf,
        symbol: String,
        #[serde(default)]
        retprobe: bool,
    },
    Kprobe {
        symbol: String,
        #[serde(default)]
        retprobe: bool,
    },
    Tracepoint {
        category: String,
        event: String,
    },
    RawTracepoint {
        event: String,
    },
    Xdp {
        interface: String,
    },
    #[serde(alias = "tcx")]
    Tc {
        interface: String,
        direction: Direction,
    },
    Cgroup {
        path: PathBuf,
    },
    // Use libbpf's section target for tracing, LSM and other self-describing hooks.
    Section,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    Ingress,
    Egress,
}

impl Direction {
    pub fn attach_type(self) -> ProgramAttachType {
        match self {
            Self::Ingress => ProgramAttachType::TcxIngress,
            Self::Egress => ProgramAttachType::TcxEgress,
        }
    }
}

impl Hook {
    pub fn infer(name: &str, section: &str) -> Result<Self> {
        let target = if let Some((kind, spec)) = section
            .split_once('/')
            .filter(|(k, _)| matches!(*k, "uprobe" | "uretprobe"))
        {
            let (library, symbol) = spec
                .rsplit_once(':')
                .context("uprobe requires library:symbol")?;
            Target::Uprobe {
                library: library.into(),
                symbol: symbol.into(),
                retprobe: kind == "uretprobe",
            }
        } else {
            Target::Section
        };
        Ok(Self {
            program: name.into(),
            target,
        })
    }

    pub fn validate(&self, ty: ProgramType, section: &str) -> Result<()> {
        use Target::*;
        let kind = section.split('/').next().unwrap_or("");
        let valid = match &self.target {
            Uprobe {
                library,
                symbol,
                retprobe,
            } => {
                ty == ProgramType::Kprobe
                    && kind == if *retprobe { "uretprobe" } else { "uprobe" }
                    && !symbol.is_empty()
                    && !library.as_os_str().is_empty()
            }
            Kprobe { symbol, retprobe } => {
                ty == ProgramType::Kprobe
                    && kind == if *retprobe { "kretprobe" } else { "kprobe" }
                    && !symbol.is_empty()
            }
            Tracepoint { category, event } => {
                ty == ProgramType::Tracepoint
                    && !category.is_empty()
                    && !event.is_empty()
                    && section
                        .split_once('/')
                        .is_some_and(|(_, s)| s == format!("{category}/{event}"))
            }
            RawTracepoint { event } => ty == ProgramType::RawTracepoint && !event.is_empty(),
            Tc { direction, .. } => {
                ty == ProgramType::SchedCls
                    && matches!((kind, direction), ("tc" | "classifier", _) | ("tcx", _))
                    && (!section.starts_with("tcx/")
                        || matches!(
                            (section, direction),
                            ("tcx/ingress", Direction::Ingress) | ("tcx/egress", Direction::Egress)
                        ))
            }
            Xdp { .. } => ty == ProgramType::Xdp,
            Cgroup { path } => kind.starts_with("cgroup") && path.is_absolute(),
            Section => {
                section.contains('/')
                    && matches!(
                        kind,
                        "kprobe"
                            | "kretprobe"
                            | "tp"
                            | "tracepoint"
                            | "raw_tp"
                            | "raw_tracepoint"
                            | "fentry"
                            | "fexit"
                            | "fmod_ret"
                            | "lsm"
                            | "tp_btf"
                            | "ksyscall"
                            | "kretsyscall"
                    )
            }
        };
        ensure!(
            valid,
            "incompatible or incomplete target {:?} for {section}",
            self.target
        );
        Ok(())
    }

    pub fn resolve(&self, fields: &[Field]) -> Result<Resolved> {
        use Target::*;
        let mut r = Resolved {
            hook: self.clone(),
            file: None,
            identity: None,
            ifindex: None,
            offset: None,
            layout: vec![],
        };
        match &self.target {
            Uprobe {
                library, symbol, ..
            } => {
                let path = if library.is_absolute() {
                    library.clone()
                } else {
                    ensure!(
                        library.file_name() == Some(library.as_os_str()),
                        "use an absolute path or SONAME"
                    );
                    let dir = match std::env::consts::ARCH {
                        "x86_64" => "/usr/lib/x86_64-linux-gnu",
                        "aarch64" => "/usr/lib/aarch64-linux-gnu",
                        _ => "/usr/lib",
                    };
                    PathBuf::from(dir).join(library)
                };
                let f = File::open(&path).with_context(|| format!("open {}", path.display()))?;
                ensure!(f.metadata()?.is_file(), "expected regular ELF target");
                let (offset, layout) = super::types::resolve(&f, symbol, fields)?;
                r.offset = Some(offset);
                r.layout = layout;
                r.file = Some(f);
            }
            Cgroup { path } => r.file = Some(File::open(path)?),
            Tc { interface, .. } | Xdp { interface } => {
                let name = CString::new(interface.as_str())?;
                // SAFETY: name is a live NUL-terminated interface name.
                let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
                if index == 0 {
                    return Err(std::io::Error::last_os_error()).context("resolve interface");
                }
                r.ifindex = Some(index as i32);
            }
            _ => {}
        }
        if let Some(file) = &r.file {
            let m = file.metadata()?;
            r.identity = Some((m.dev(), m.ino()));
        }
        Ok(r)
    }
}

// Keep the opened inode stable across resolution and attachment.
pub struct Resolved {
    pub hook: Hook,
    pub file: Option<File>,
    pub identity: Option<(u64, u64)>,
    pub offset: Option<usize>,
    pub ifindex: Option<i32>,
    pub layout: Vec<u32>,
}

impl Resolved {
    pub fn key(&self) -> String {
        let target = match (&self.hook.target, self.identity) {
            (Target::Uprobe { retprobe, .. }, Some(id)) => {
                format!("uprobe:{id:?}:{:?}:{retprobe}", self.offset)
            }
            (Target::Cgroup { .. }, Some(id)) => format!("cgroup:{id:?}"),
            _ => format!("{:?}:{:?}", self.hook.target, self.ifindex),
        };
        format!("{}:{target}", self.hook.program)
    }

    pub fn attach(&self, p: ProgramMut<'_>) -> Result<Link> {
        use Target::*;
        let file_fd = || {
            self.file
                .as_ref()
                .map(AsRawFd::as_raw_fd)
                .context("missing file")
        };
        let index = || self.ifindex.context("missing interface");
        Ok(match &self.hook.target {
            Uprobe { retprobe, .. } => p.attach_uprobe(
                *retprobe,
                -1,
                format!("/proc/self/fd/{}", file_fd()?),
                self.offset.context("missing offset")?,
            )?,
            Kprobe { retprobe, symbol } => p.attach_kprobe(*retprobe, symbol)?,
            Tracepoint { .. } => p.attach()?,
            RawTracepoint { event } => p.attach_raw_tracepoint(event)?,
            Section => p.attach()?,
            Xdp { .. } => p.attach_xdp(index()?)?,
            Cgroup { .. } => p.attach_cgroup(file_fd()?)?,
            Tc { .. } => {
                // SAFETY: libbpf borrows the loaded program for this call. A successful
                // result transfers one owning link reference to Link.
                let ptr = unsafe {
                    libbpf_sys::bpf_program__attach_tcx(
                        p.as_libbpf_object().as_ptr(),
                        index()?,
                        std::ptr::null(),
                    )
                };
                let ptr = NonNull::new(ptr).ok_or_else(std::io::Error::last_os_error)?;
                unsafe { Link::from_ptr(ptr) }
            }
        })
    }
}
