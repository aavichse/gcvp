//! User ELF resolution. Kernel BTF / CO-RE relocations are handled by libbpf.
use super::*;
use object::{Object as _, ObjectSection, ObjectSegment, ObjectSymbol};
use std::{collections::BTreeSet, fs::File, io::Read};

pub fn resolve(mut file: &File, symbol: &str, fields: &[Field]) -> Result<(usize, Vec<u32>)> {
    const LIMIT: u64 = 256 * 1024 * 1024;
    ensure!(
        file.metadata()?.len() <= LIMIT,
        "ELF exceeds inspection limit"
    );
    let mut buf = Vec::new();
    (&mut file).take(LIMIT + 1).read_to_end(&mut buf)?;
    ensure!(buf.len() as u64 <= LIMIT, "ELF exceeds inspection limit");
    let elf = object::File::parse(buf.as_slice())?;
    ensure!(
        elf.format() == object::BinaryFormat::Elf
            && elf.is_64()
            && elf.is_little_endian()
            && matches!(
                (std::env::consts::ARCH, elf.architecture()),
                ("x86_64", object::Architecture::X86_64)
                    | ("aarch64", object::Architecture::Aarch64)
            ),
        "incompatible target ABI"
    );
    let addresses: BTreeSet<_> = elf
        .dynamic_symbols()
        .chain(elf.symbols())
        .filter(|s| {
            s.is_definition() && s.kind() == object::SymbolKind::Text && s.name() == Ok(symbol)
        })
        .map(|s| s.address())
        .collect();
    ensure!(
        addresses.len() == 1,
        "missing or ambiguous function {symbol}"
    );
    let addr = addresses.into_iter().next().unwrap();
    let offset = elf
        .segments()
        .find_map(|segment| {
            let object::SegmentFlags::Elf { p_flags } = segment.flags() else {
                return None;
            };
            if p_flags & object::elf::PF_X == 0 {
                return None;
            }
            let delta = addr.checked_sub(segment.address())?;
            let (start, len) = segment.file_range();
            if delta >= len {
                return None;
            }
            start.checked_add(delta)
        })
        .context("function outside executable file range")?;
    ensure!(offset < buf.len() as u64, "function beyond end of file");
    let offsets = if fields.is_empty() {
        vec![]
    } else {
        layout(&elf, fields)?
    };
    Ok((offset.try_into()?, offsets))
}

// Only accept direct, byte-addressable members with a constant location.
fn layout(elf: &object::File<'_>, fields: &[Field]) -> Result<Vec<u32>> {
    let dwarf = gimli::Dwarf::load(|id| -> Result<_> {
        let bytes = elf
            .section_by_name(id.name())
            .map(|s| s.data())
            .transpose()?
            .unwrap_or_default();
        Ok(gimli::EndianSlice::new(bytes, gimli::LittleEndian))
    })?;
    let mut result = vec![None; fields.len()];
    let mut units = dwarf.units();
    while let Some(header) = units.next()? {
        let unit = dwarf.unit(header)?;
        let mut entries = unit.entries();
        let mut depth = 0;
        let mut parent = None;
        while let Some((delta, entry)) = entries.next_dfs()? {
            depth += delta;
            if parent.as_ref().is_some_and(|(d, _)| depth <= *d) {
                parent = None
            }
            if entry.tag() != gimli::DW_TAG_structure_type && entry.tag() != gimli::DW_TAG_member {
                continue;
            }
            let Some(attr) = entry.attr_value(gimli::DW_AT_name)? else {
                continue;
            };
            let name = dwarf.attr_string(&unit, attr)?.to_string_lossy();
            if entry.tag() == gimli::DW_TAG_structure_type {
                parent = Some((depth, name.into_owned()));
                continue;
            }
            let Some((d, ty)) = &parent else { continue };
            if depth != d + 1 {
                continue;
            }
            for (i, field) in fields.iter().enumerate() {
                if ty != &field.name || field.member != name {
                    continue;
                }
                ensure!(
                    entry.attr_value(gimli::DW_AT_bit_size)?.is_none(),
                    "bitfields unsupported"
                );
                let offset = u32::try_from(
                    entry
                        .attr_value(gimli::DW_AT_data_member_location)?
                        .and_then(|v| v.udata_value())
                        .context("nonconstant member offset")?,
                )?;
                ensure!(
                    result[i].is_none_or(|v| v == offset),
                    "ambiguous member layout"
                );
                result[i] = Some(offset);
            }
        }
    }
    result
        .into_iter()
        .zip(fields)
        .map(|(v, f)| v.with_context(|| format!("missing DWARF member {}.{}", f.name, f.member)))
        .collect()
}
