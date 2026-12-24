use super::*;
use libbpf_rs::query::{LinkTypeInfo, PerfEventType};
use libbpf_rs::{libbpf_sys, AsRawLibbpf};

pub(super) struct Plan {
    pub hooks: Vec<Hook>,
    selected: BTreeSet<String>,
}

fn open(spec: &PatchSpec) -> Result<OpenObject> {
    Ok(ObjectBuilder::default()
        .name("vp")?
        .open_memory(&spec.artifact)?)
}

impl Plan {
    pub fn build(spec: &PatchSpec) -> Result<Self> {
        use object::{Object as _, ObjectSection, ObjectSymbol};
        let cfg = &spec.native;
        if let Some(arch) = &cfg.arch {
            ensure!(
                arch == std::env::consts::ARCH,
                "unsupported architecture {arch}"
            );
        }
        // This author declaration pairs a reviewed observation artifact with
        // its manifest. Renaming an enforcement variant must not enable it in
        // monitor mode. The marker is not a substitute for artifact review.
        let elf = object::File::parse(spec.artifact.as_slice())?;
        let marker = elf.symbols().find(|s| s.name() == Ok("vp_monitor_only"));
        if let Some(s) = &marker {
            let section =
                elf.section_by_index(s.section_index().context("missing monitor section")?)?;
            let expected = if elf.is_little_endian() {
                1u32.to_le_bytes()
            } else {
                1u32.to_be_bytes()
            };
            ensure!(
                s.kind() == object::SymbolKind::Data
                    && section.name()? == ".rodata"
                    && section.data_range(s.address(), s.size())? == Some(expected.as_slice()),
                "invalid vp_monitor_only declaration"
            );
        }
        ensure!(
            marker.is_some() == (spec.mode == Some(crate::command::Mode::Monitor)),
            "ELF monitoring declaration does not match the requested mode"
        );
        let obj = open(spec)?;
        let mut hooks = cfg.attach.clone();
        if hooks.is_empty() {
            let mut programs = obj.progs();
            let p = programs.next().context("empty ELF")?;
            ensure!(
                programs.next().is_none(),
                "multiple programs require explicit attach"
            );
            hooks.push(Hook::infer(
                p.name().to_str().context("program name")?,
                p.section().to_str().context("section")?,
            )?);
        }
        let mut selected = BTreeSet::new();
        let mut tc_directions = BTreeMap::new();
        for hook in &hooks {
            let p = obj
                .progs()
                .find(|p| p.name() == hook.program.as_str())
                .with_context(|| format!("unknown entry {}", hook.program))?;
            hook.validate(p.prog_type(), p.section().to_str().context("section")?)?;
            if let Target::Tc { direction, .. } = hook.target {
                let previous = tc_directions.insert(&hook.program, direction);
                ensure!(
                    previous.is_none_or(|v| v == direction),
                    "a TCX program cannot be loaded for both ingress and egress"
                );
            }
            ensure!(
                cfg.structures.is_empty() || matches!(hook.target, Target::Uprobe { .. }),
                "DWARF specialization requires uprobe targets"
            );
            selected.insert(hook.program.clone());
        }
        let mut slots = BTreeSet::new();
        let check_map = |name: &str, index: u32, kind: MapType| -> Result<()> {
            let m = obj
                .maps()
                .find(|m| m.name() == name)
                .with_context(|| format!("missing map {name}"))?;
            ensure!(
                m.map_type() == kind && index < m.max_entries(),
                "invalid {kind:?} map or index: {name}[{index}]"
            );
            Ok(())
        };
        for m in obj.maps() {
            // SAFETY: borrowed open-map pointer remains valid for this query.
            ensure!(
                unsafe { libbpf_sys::bpf_map__pin_path(m.as_libbpf_object().as_ptr()) }.is_null(),
                "implicit map pinning is unsupported"
            );
        }
        for s in &cfg.tail_calls {
            ensure!(slots.insert((&s.map, s.index)), "duplicate slot");
            check_map(&s.map, s.index, MapType::ProgArray)?;
            let p = obj
                .progs()
                .find(|p| p.name() == s.program.as_str())
                .context("missing tail-call target")?;
            ensure!(
                obj.progs().any(|entry| entry.prog_type() == p.prog_type()
                    && hooks.iter().any(|h| h.program.as_str() == entry.name())),
                "no compatible caller"
            );
            selected.insert(s.program.clone());
        }
        for f in &cfg.structures {
            ensure!(slots.insert((&f.map, f.index)), "duplicate offset slot");
            check_map(&f.map, f.index, MapType::Array)?;
        }
        for name in &cfg.counters {
            check_map(name, 0, MapType::PercpuArray)?;
        }
        Ok(Self { hooks, selected })
    }
}

struct Receipt {
    link: Link,
    target: Resolved,
    program_id: u32,
}

impl Receipt {
    fn verify(&self) -> Result<u32> {
        let info = self.link.info()?;
        ensure!(
            info.prog_id == self.program_id,
            "foreign program on link {}",
            info.id
        );
        let target = &self.target;
        let matches_target = match info.info {
            LinkTypeInfo::Tcx(tcx) => matches!(
                target.hook.target,
                Target::Tc {direction, ..} if tcx.attach_type as u32 == direction.attach_type() as u32
                     && Some(tcx.ifindex as i32) == target.ifindex
            ),
            LinkTypeInfo::Xdp(xdp) => Some(xdp.ifindex as i32) == target.ifindex,
            LinkTypeInfo::PerfEvent(perf) => match perf.event_type {
                PerfEventType::Uprobe {
                    offset,
                    is_retprobe,
                    ..
                } => matches!(
                    target.hook.target,
                    Target::Uprobe { retprobe, .. } if retprobe == is_retprobe
                        && Some(offset as usize) == target.offset
                ),
                _ => true,
            },
            // Older kernels do not report all target attributes.
            _ => true,
        };
        ensure!(matches_target, "target changed for link {}", info.id);
        Ok(info.id)
    }
}

pub(super) struct Deployment {
    // Rust drops fields in declaration order. Release links before maps/programs.
    links: BTreeMap<String, Receipt>,
    pub(super) object: Object,
}

impl Deployment {
    pub fn links(&self) -> impl Iterator<Item = &Link> {
        self.links.values().map(|entry| &entry.link)
    }
    pub fn load(
        spec: &PatchSpec,
        plan: &Plan,
        layout: &[u32],
        targets: Vec<Resolved>,
    ) -> Result<Self> {
        let mut obj = open(spec)?;
        for mut p in obj.progs_mut() {
            let name = p.name().to_str().context("program name")?;
            p.set_autoload(plan.selected.contains(name));
            for hook in plan.hooks.iter().filter(|h| h.program == name) {
                if let Target::Tc { direction, .. } = hook.target {
                    p.set_attach_type(direction.attach_type());
                }
            }
        }
        let object = obj.load().context(
            "kernel rejected BPF object; check permissions, BTF and required hook capabilities",
        )?;
        let mut deployment = Self {
            links: BTreeMap::new(),
            object,
        };
        let cfg = &spec.native;
        for (field, offset) in cfg.structures.iter().zip(layout) {
            let map = deployment.map(&field.map)?;
            ensure!(map.value_size() == 4, "offset map must contain u32");
            map.update(
                &field.index.to_ne_bytes(),
                &offset.to_ne_bytes(),
                MapFlags::ANY,
            )?;
        }
        for name in &cfg.counters {
            ensure!(
                deployment.map(name)?.value_size() == 8,
                "counter must be a per-CPU u64"
            );
        }
        deployment.check_slots(cfg, true, None)?;
        deployment.extend(targets)?;
        Ok(deployment)
    }

    pub(super) fn map(&self, name: &str) -> Result<libbpf_rs::Map<'_>> {
        self.object
            .maps()
            .find(|m| m.name() == name)
            .with_context(|| format!("missing map {name}"))
    }
    fn program(&self, name: &str) -> Result<Program<'_>> {
        self.object
            .progs()
            .find(|p| p.name() == name)
            .with_context(|| format!("missing program {name}"))
    }
    fn check_slots(
        &self,
        cfg: &Config,
        repair: bool,
        mut drift: Option<&mut Vec<String>>,
    ) -> Result<Vec<Value>> {
        let mut slots = Vec::new();
        for s in &cfg.tail_calls {
            let program = self.program(&s.program)?;
            let id = Program::id_from_fd(program.as_fd())?;
            let map = self.map(&s.map)?;
            let key = s.index.to_ne_bytes();
            // Only fill empty slots in our private array. Never replace an
            // unexpected program. Writes use an FD and reads return an ID.
            let mut value = map.lookup(&key, MapFlags::ANY)?;
            if value.is_none() && repair {
                map.update(
                    &key,
                    &program.as_fd().as_raw_fd().to_ne_bytes(),
                    MapFlags::ANY,
                )?;
                value = map.lookup(&key, MapFlags::ANY)?;
            }
            let actual = value
                .as_deref()
                .map(|v| v.try_into().map(u32::from_ne_bytes))
                .transpose()?;
            if actual != Some(id) {
                let message = format!(
                    "slot mismatch {}[{}]: expected {id}, found {actual:?}",
                    s.map, s.index
                );
                match &mut drift {
                    None => anyhow::bail!(message),
                    Some(errors) => errors.push(message),
                }
            }
            slots.push(json!({
                "map": s.map, "map_id": map.info()?.info.id, "index": s.index,
                "program": s.program, "program_id": actual
            }));
        }
        Ok(slots)
    }

    pub fn extend(&mut self, targets: Vec<Resolved>) -> Result<()> {
        let mut pending = BTreeMap::new();
        for target in targets {
            let key = target.key();
            if self.links.contains_key(&key) || pending.contains_key(&key) {
                continue;
            }
            let name = &target.hook.program;
            let p = self
                .object
                .progs_mut()
                .find(|p| p.name() == name.as_str())
                .context("missing entry program")?;
            let program_id = Program::id_from_fd(p.as_fd())?;
            let link = target.attach(p).with_context(|| format!("attach {name}"))?;
            let receipt = Receipt {
                link,
                target,
                program_id,
            };
            receipt.verify()?;
            pending.insert(key, receipt);
        }
        // On any earlier failure only staged links are dropped. Retain old inode
        // bindings because an existing process may still have that file mapped.
        self.links.append(&mut pending);
        Ok(())
    }

    fn counter(&self, name: &str) -> Result<u64> {
        let values = self
            .map(name)?
            .lookup_percpu(&0u32.to_ne_bytes(), MapFlags::ANY)?
            .context("counter unavailable")?;
        let mut sum = 0u64;
        for value in values {
            sum = sum.saturating_add(u64::from_ne_bytes(value.as_slice().try_into()?));
        }
        Ok(sum)
    }

    pub fn inspect(&self, cfg: &Config, repair: bool, drift: &mut Vec<String>) -> Result<Value> {
        let slots = self.check_slots(cfg, repair, Some(drift))?;
        let mut links = Vec::new();
        for entry in self.links.values() {
            let id = entry.verify()?;
            let t = &entry.target;
            links.push(
                json!({"link_id":id,"program_id":entry.program_id,"hook":t.hook,
                "device_inode":t.identity,"file_offset":t.offset,"ifindex":t.ifindex}),
            );
        }
        let mut programs = Vec::new();
        for p in self.object.progs().filter(|p| p.autoload()) {
            programs.push(json!({
                "name":p.name().to_string_lossy(),
                "id":Program::id_from_fd(p.as_fd())?,
                "type":format!("{:?}",p.prog_type())
            }));
        }
        let mut maps = Vec::new();
        for map in self.object.maps() {
            maps.push(json!({
                "name":map.name().to_string_lossy(), "id":map.info()?.info.id,
                "type":format!("{:?}",map.map_type()), "max_entries":map.max_entries()
            }));
        }
        let mut counters = BTreeMap::new();
        let mut counter_errors = BTreeMap::new();
        for name in &cfg.counters {
            match self.counter(name) {
                Ok(value) => {
                    counters.insert(name, value);
                }
                Err(e) => {
                    counter_errors.insert(name, format!("{e:#}"));
                }
            }
        }
        let mut data = json!({
            "programs":programs,"maps":maps,"attachments":links,
            "tail_calls":slots,"counters":counters
        });
        if !counter_errors.is_empty() {
            data["counter_errors"] = json!(counter_errors);
        }
        Ok(data)
    }
}
