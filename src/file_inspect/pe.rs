use anyhow::{Context, Result, bail};

use super::binary::{
    bounded_name, display_section_name, is_packer_section_name, range_entropy, read_c_string,
    read_u16, read_u32, read_u64,
};
use super::{
    ChecksumVerification, ExecutableReport, ExecutableSection, ForwardedExport, ImportLibrary,
    MAX_EXECUTABLE_SECTIONS, MAX_EXECUTABLE_STRING_BYTES, MAX_EXPORTS, MAX_IMPORT_LIBRARIES,
    MAX_IMPORT_SYMBOLS, OverlayReport,
};

pub(super) fn inspect_pe(bytes: &[u8]) -> Result<Option<ExecutableReport>> {
    if !bytes.starts_with(b"MZ") {
        return Ok(None);
    }
    let pe_offset = read_u32(bytes, 0x3C, true).context("truncated DOS/PE header")? as usize;
    if bytes.get(pe_offset..pe_offset.saturating_add(4)) != Some(b"PE\0\0") {
        bail!("DOS MZ header does not point to a valid PE signature");
    }
    let machine = read_u16(bytes, pe_offset + 4, true).context("truncated PE COFF header")?;
    let sections = read_u16(bytes, pe_offset + 6, true).context("truncated PE section count")?;
    let timestamp = read_u32(bytes, pe_offset + 8, true).context("truncated PE timestamp")?;
    let optional = pe_offset.checked_add(24).context("invalid PE offset")?;
    let magic = read_u16(bytes, optional, true).context("truncated PE optional header")?;
    let bits = match magic {
        0x10B => 32,
        0x20B => 64,
        _ => bail!("unsupported PE optional-header magic 0x{magic:04X}"),
    };
    let entry = read_u32(bytes, optional + 16, true).context("truncated PE entry point")?;
    let subsystem = read_u16(bytes, optional + 68, true).context("truncated PE subsystem")?;
    let mut report = ExecutableReport {
        format: "PE".to_owned(),
        architecture: pe_machine(machine),
        bits,
        endianness: Some("little".to_owned()),
        kind: "executable image".to_owned(),
        entry_point: format!("RVA 0x{entry:X}"),
        sections,
        subsystem: Some(pe_subsystem(subsystem)),
        timestamp: Some(timestamp),
        section_details: Vec::new(),
        sections_truncated: false,
        imports: Vec::new(),
        imports_truncated: false,
        exports: Vec::new(),
        exports_truncated: false,
        overlay: None,
        signature_present: None,
        interpreter: None,
        needed_libraries: Vec::new(),
        needed_libraries_truncated: false,
        rpath: None,
        runpath: None,
        stripped: None,
        debug_info_present: None,
        parse_warnings: Vec::new(),
        suspicious_properties: Vec::new(),
        imphash: None,
        rich_header: None,
        tls_callbacks: None,
        universal_architectures: Vec::new(),
        dotnet: None,
        authenticode: None,
        checksum_verification: verify_pe_checksum(bytes, optional + 64),
        forwarded_exports: Vec::new(),
        delay_imports: Vec::new(),
        code_signature_summary: None,
        elf_hardening: None,
    };
    if let Some(chk) = &report.checksum_verification
        && chk.status == "mismatch"
    {
        report.suspicious_properties.push(format!(
            "PE Optional Header checksum mismatch (claimed {}, computed {})",
            chk.claimed, chk.computed
        ));
    }
    report.rich_header = super::pe_extra::rich_header(bytes, pe_offset);
    enrich_pe(bytes, pe_offset, optional, bits, sections, &mut report);
    super::pe_extra::annotate(&mut report, entry);
    Ok(Some(report))
}

#[derive(Debug, Clone)]
struct PeSectionMap {
    virtual_address: u32,
    virtual_size: u32,
    raw_offset: u32,
    raw_size: u32,
}

fn enrich_pe(
    bytes: &[u8],
    pe_offset: usize,
    optional: usize,
    bits: u8,
    declared_sections: u16,
    report: &mut ExecutableReport,
) {
    let Some(optional_size) = read_u16(bytes, pe_offset.saturating_add(20), true) else {
        report
            .parse_warnings
            .push("PE optional-header size is unavailable".to_owned());
        return;
    };
    let minimum_optional_size = if bits == 64 { 112 } else { 96 };
    if usize::from(optional_size) < minimum_optional_size {
        report.parse_warnings.push(format!(
            "PE optional header is too small for extended inspection: {optional_size} bytes"
        ));
        return;
    }
    let Some(section_table) = optional.checked_add(usize::from(optional_size)) else {
        report
            .parse_warnings
            .push("PE section-table offset overflowed".to_owned());
        return;
    };
    let section_count = usize::from(declared_sections).min(MAX_EXECUTABLE_SECTIONS);
    report.sections_truncated = usize::from(declared_sections) > section_count;
    let mut section_maps = Vec::new();
    let mut section_raw_end = read_u32(bytes, optional.saturating_add(60), true)
        .map(u64::from)
        .unwrap_or(0);
    for index in 0..section_count {
        let Some(offset) = section_table.checked_add(index.saturating_mul(40)) else {
            report
                .parse_warnings
                .push("PE section-header offset overflowed".to_owned());
            break;
        };
        let Some(header) = bytes.get(offset..offset.saturating_add(40)) else {
            report
                .parse_warnings
                .push(format!("PE section table is truncated at entry {index}"));
            break;
        };
        let name = bounded_name(&header[..8]);
        let virtual_size = read_u32(header, 8, true).unwrap_or(0);
        let virtual_address = read_u32(header, 12, true).unwrap_or(0);
        let raw_size = read_u32(header, 16, true).unwrap_or(0);
        let raw_offset = read_u32(header, 20, true).unwrap_or(0);
        let characteristics = read_u32(header, 36, true).unwrap_or(0);
        let readable = characteristics & 0x4000_0000 != 0;
        let writable = characteristics & 0x8000_0000 != 0;
        let executable = characteristics & 0x2000_0000 != 0;
        let raw_end = u64::from(raw_offset).saturating_add(u64::from(raw_size));
        if raw_size > 0 && raw_end > bytes.len() as u64 {
            report.parse_warnings.push(format!(
                "PE section '{}' raw range extends beyond the file",
                display_section_name(&name, index)
            ));
        } else {
            section_raw_end = section_raw_end.max(raw_end);
        }
        if writable && executable {
            report.suspicious_properties.push(format!(
                "PE section '{}' is writable and executable",
                display_section_name(&name, index)
            ));
        }
        if is_packer_section_name(&name) {
            report.suspicious_properties.push(format!(
                "PE section '{}' uses a packer-associated name",
                display_section_name(&name, index)
            ));
        }
        report.section_details.push(ExecutableSection {
            name: display_section_name(&name, index),
            virtual_address: format!("RVA 0x{virtual_address:X}"),
            file_offset: u64::from(raw_offset),
            file_size: u64::from(raw_size),
            memory_size: u64::from(virtual_size),
            readable: Some(readable),
            allocated: None,
            writable,
            executable,
            entropy: range_entropy(bytes, u64::from(raw_offset), u64::from(raw_size)),
        });
        section_maps.push(PeSectionMap {
            virtual_address,
            virtual_size,
            raw_offset,
            raw_size,
        });
    }

    let directory_count_offset = optional + if bits == 64 { 108 } else { 92 };
    let directory_start = optional + if bits == 64 { 112 } else { 96 };
    let directory_count = read_u32(bytes, directory_count_offset, true).unwrap_or(0) as usize;
    let optional_end = optional.saturating_add(usize::from(optional_size));
    let directory = |index: usize| -> Option<(u32, u32)> {
        if index >= directory_count {
            return None;
        }
        let offset = directory_start.checked_add(index.checked_mul(8)?)?;
        if offset.checked_add(8)? > optional_end {
            return None;
        }
        Some((
            read_u32(bytes, offset, true)?,
            read_u32(bytes, offset + 4, true)?,
        ))
    };
    let size_of_headers = read_u32(bytes, optional + 60, true).unwrap_or(0);
    if let Some((export_rva, export_size)) = directory(0)
        && export_rva != 0
        && export_size != 0
    {
        parse_pe_exports(
            bytes,
            export_rva,
            export_size,
            &section_maps,
            size_of_headers,
            report,
        );
    }
    if let Some((import_rva, import_size)) = directory(1)
        && import_rva != 0
        && import_size != 0
    {
        parse_pe_imports(
            bytes,
            import_rva,
            import_size,
            bits,
            &section_maps,
            size_of_headers,
            report,
        );
    }

    if let Some((delay_rva, delay_size)) = directory(13)
        && delay_rva != 0
        && delay_size != 0
    {
        let image_base = if bits == 64 {
            read_u64(bytes, optional + 24, true).unwrap_or(0)
        } else {
            u64::from(read_u32(bytes, optional + 28, true).unwrap_or(0))
        };
        parse_pe_delay_imports(
            bytes,
            delay_rva,
            delay_size,
            bits,
            image_base,
            &section_maps,
            size_of_headers,
            report,
        );
    }

    if let Some((cli_rva, cli_size)) = directory(14)
        && cli_rva != 0
        && cli_size != 0
    {
        match pe_rva_to_offset(cli_rva, &section_maps, size_of_headers) {
            Some(cli_offset) => {
                if let Some((dotnet, findings)) = super::dotnet::inspect(
                    bytes,
                    cli_offset,
                    |rva| pe_rva_to_offset(rva, &section_maps, size_of_headers),
                    &mut report.parse_warnings,
                ) {
                    report.suspicious_properties.extend(findings);
                    report.dotnet = Some(dotnet);
                }
            }
            None => report
                .parse_warnings
                .push("PE CLI header cannot be mapped to file data".to_owned()),
        }
    }

    if let Some((tls_rva, tls_size)) = directory(9)
        && tls_rva != 0
        && tls_size != 0
    {
        let image_base = if bits == 64 {
            read_u64(bytes, optional + 24, true)
        } else {
            read_u32(bytes, optional + 28, true).map(u64::from)
        };
        let count = pe_rva_to_offset(tls_rva, &section_maps, size_of_headers).and_then(|offset| {
            super::pe_extra::tls_callback_count(bytes, offset, bits, image_base?, |rva| {
                pe_rva_to_offset(rva, &section_maps, size_of_headers)
            })
        });
        match count {
            Some(count) => {
                report.tls_callbacks = Some(count);
                if count > 0 {
                    report.suspicious_properties.push(format!(
                        "PE declares {count} TLS callback(s), which run before the entry point"
                    ));
                }
            }
            None => report
                .parse_warnings
                .push("PE TLS directory cannot be mapped to file data".to_owned()),
        }
    }

    let mut certificate_range = None;
    if let Some((certificate_offset, certificate_size)) = directory(4) {
        report.signature_present = Some(false);
        if certificate_offset != 0 && certificate_size != 0 {
            let start = u64::from(certificate_offset);
            let end = start.saturating_add(u64::from(certificate_size));
            if end <= bytes.len() as u64 {
                report.signature_present = Some(true);
                certificate_range = Some((start, end));
                if let Some(details) = super::authenticode::inspect(
                    &bytes[start as usize..end as usize],
                    &mut report.parse_warnings,
                ) {
                    report
                        .suspicious_properties
                        .extend(super::authenticode::findings(&details));
                    report.authenticode = Some(details);
                }
            } else {
                report.parse_warnings.push(
                    "PE certificate table points outside the file; signature presence is invalid"
                        .to_owned(),
                );
            }
        }
    }
    let file_len = bytes.len() as u64;
    if section_raw_end < file_len {
        let overlay_size = file_len - section_raw_end;
        let includes_certificate_table = certificate_range
            .is_some_and(|(start, end)| start >= section_raw_end && end <= file_len);
        report.overlay = Some(OverlayReport {
            offset: section_raw_end,
            size: overlay_size,
            includes_certificate_table,
        });
        let certificate_only = certificate_range
            .is_some_and(|(start, end)| start == section_raw_end && end == file_len);
        if !certificate_only {
            report.suspicious_properties.push(format!(
                "PE file contains {overlay_size} bytes after mapped section data"
            ));
        }
    }
}

fn parse_pe_imports(
    bytes: &[u8],
    directory_rva: u32,
    directory_size: u32,
    bits: u8,
    sections: &[PeSectionMap],
    size_of_headers: u32,
    report: &mut ExecutableReport,
) {
    let Some(start) = pe_rva_to_offset(directory_rva, sections, size_of_headers) else {
        report
            .parse_warnings
            .push("PE import directory RVA cannot be mapped to file data".to_owned());
        return;
    };
    let descriptor_limit = (usize::try_from(directory_size).unwrap_or(usize::MAX) / 20)
        .saturating_add(1)
        .min(MAX_IMPORT_LIBRARIES + 1);
    let mut symbols_seen = 0_usize;
    for index in 0..descriptor_limit {
        let offset = start.saturating_add(index.saturating_mul(20));
        let Some(descriptor) = bytes.get(offset..offset.saturating_add(20)) else {
            report
                .parse_warnings
                .push("PE import descriptor table is truncated".to_owned());
            break;
        };
        if descriptor.iter().all(|byte| *byte == 0) {
            break;
        }
        if report.imports.len() >= MAX_IMPORT_LIBRARIES {
            report.imports_truncated = true;
            break;
        }
        let original_thunk = read_u32(descriptor, 0, true).unwrap_or(0);
        let name_rva = read_u32(descriptor, 12, true).unwrap_or(0);
        let first_thunk = read_u32(descriptor, 16, true).unwrap_or(0);
        let name = pe_rva_to_offset(name_rva, sections, size_of_headers)
            .and_then(|offset| read_c_string(bytes, offset, MAX_EXECUTABLE_STRING_BYTES))
            .unwrap_or_else(|| {
                report
                    .parse_warnings
                    .push(format!("PE import library name {index} is unavailable"));
                format!("<library-{index}>")
            });
        let thunk_rva = if original_thunk != 0 {
            original_thunk
        } else {
            first_thunk
        };
        let mut library = ImportLibrary {
            name,
            symbols: Vec::new(),
            symbols_truncated: false,
        };
        if !read_pe_thunk_library(
            bytes,
            &mut library,
            thunk_rva,
            bits,
            0,
            sections,
            size_of_headers,
            &mut symbols_seen,
            &mut report.parse_warnings,
        ) {
            report.imports_truncated = true;
        }
        report.imports.push(library);
    }
}

#[allow(clippy::too_many_arguments)]
fn read_pe_thunk_library(
    bytes: &[u8],
    library: &mut ImportLibrary,
    thunk_rva: u32,
    bits: u8,
    va_base: u64,
    sections: &[PeSectionMap],
    size_of_headers: u32,
    symbols_seen: &mut usize,
    warnings: &mut Vec<String>,
) -> bool {
    let Some(thunk_start) = pe_rva_to_offset(thunk_rva, sections, size_of_headers) else {
        warnings.push(format!(
            "PE import thunk table for '{}' is unavailable",
            library.name
        ));
        return true;
    };
    let thunk_size = if bits == 64 { 8 } else { 4 };
    let ordinal_mask = if bits == 64 {
        0x8000_0000_0000_0000
    } else {
        0x8000_0000
    };
    loop {
        if *symbols_seen >= MAX_IMPORT_SYMBOLS {
            library.symbols_truncated = true;
            return false;
        }
        let offset = thunk_start.saturating_add(library.symbols.len() * thunk_size);
        let value = if bits == 64 {
            read_u64(bytes, offset, true)
        } else {
            read_u32(bytes, offset, true).map(u64::from)
        };
        let Some(value) = value else {
            warnings.push(format!(
                "PE import thunk table for '{}' is truncated",
                library.name
            ));
            break;
        };
        if value == 0 {
            break;
        }
        let symbol = if value & ordinal_mask != 0 {
            format!("#{}", value & 0xffff)
        } else {
            let resolved_rva = if va_base > 0 && value >= va_base {
                value - va_base
            } else {
                value
            };
            if let Ok(rva32) = u32::try_from(resolved_rva) {
                pe_rva_to_offset(rva32, sections, size_of_headers)
                    .and_then(|offset| offset.checked_add(2))
                    .and_then(|offset| read_c_string(bytes, offset, MAX_EXECUTABLE_STRING_BYTES))
                    .unwrap_or_else(|| "<unresolved-name>".to_owned())
            } else {
                "<invalid-name-rva>".to_owned()
            }
        };
        library.symbols.push(symbol);
        *symbols_seen += 1;
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn parse_pe_delay_imports(
    bytes: &[u8],
    directory_rva: u32,
    directory_size: u32,
    bits: u8,
    image_base: u64,
    sections: &[PeSectionMap],
    size_of_headers: u32,
    report: &mut ExecutableReport,
) {
    let Some(start) = pe_rva_to_offset(directory_rva, sections, size_of_headers) else {
        report
            .parse_warnings
            .push("PE delay-import directory RVA cannot be mapped to file data".to_owned());
        return;
    };
    let descriptor_limit = (usize::try_from(directory_size).unwrap_or(usize::MAX) / 32)
        .saturating_add(1)
        .min(MAX_IMPORT_LIBRARIES + 1);
    let mut symbols_seen = 0_usize;
    let to_rva = |attrs: u32, raw: u32| -> u32 {
        if raw == 0 || (attrs & 1) != 0 {
            return raw;
        }
        let raw64 = u64::from(raw);
        if image_base > 0 && raw64 >= image_base {
            u32::try_from(raw64 - image_base).unwrap_or(raw)
        } else {
            raw
        }
    };
    for index in 0..descriptor_limit {
        let offset = start.saturating_add(index.saturating_mul(32));
        let Some(descriptor) = bytes.get(offset..offset.saturating_add(32)) else {
            report
                .parse_warnings
                .push("PE delay-import descriptor table is truncated".to_owned());
            break;
        };
        if descriptor.iter().all(|byte| *byte == 0) {
            break;
        }
        if report.delay_imports.len() >= MAX_IMPORT_LIBRARIES {
            report.imports_truncated = true;
            break;
        }
        let attrs = read_u32(descriptor, 0, true).unwrap_or(0);
        let raw_name = read_u32(descriptor, 4, true).unwrap_or(0);
        let raw_iat = read_u32(descriptor, 12, true).unwrap_or(0);
        let raw_int = read_u32(descriptor, 16, true).unwrap_or(0);
        if raw_name == 0 && raw_iat == 0 && raw_int == 0 {
            break;
        }
        let name_rva = to_rva(attrs, raw_name);
        let name = pe_rva_to_offset(name_rva, sections, size_of_headers)
            .and_then(|off| read_c_string(bytes, off, MAX_EXECUTABLE_STRING_BYTES))
            .unwrap_or_else(|| {
                report
                    .parse_warnings
                    .push(format!("PE delay-import DLL {index} name is unavailable"));
                format!("<delay-library-{index}>")
            });
        let thunk_rva = if raw_int != 0 {
            to_rva(attrs, raw_int)
        } else {
            to_rva(attrs, raw_iat)
        };
        let va_base = if (attrs & 1) == 0 { image_base } else { 0 };
        let mut library = ImportLibrary {
            name,
            symbols: Vec::new(),
            symbols_truncated: false,
        };
        if !read_pe_thunk_library(
            bytes,
            &mut library,
            thunk_rva,
            bits,
            va_base,
            sections,
            size_of_headers,
            &mut symbols_seen,
            &mut report.parse_warnings,
        ) {
            report.imports_truncated = true;
        }
        report.delay_imports.push(library);
    }
}

fn verify_pe_checksum(bytes: &[u8], checksum_offset: usize) -> Option<ChecksumVerification> {
    let claimed = read_u32(bytes, checksum_offset, true)?;
    let mut sum: u32 = 0;
    let len = bytes.len();
    for offset in (0..len).step_by(2) {
        let in_chk = |idx: usize| idx >= checksum_offset && idx < checksum_offset + 4;
        let b0 = if in_chk(offset) { 0 } else { bytes[offset] };
        let b1 = if offset + 1 >= len || in_chk(offset + 1) {
            0
        } else {
            bytes[offset + 1]
        };
        sum += u32::from(u16::from_le_bytes([b0, b1]));
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum = (sum & 0xFFFF) + (sum >> 16);
    let computed = ((sum & 0xFFFF) as u64 + len as u64) as u32;
    let status = if claimed == 0 {
        "unset"
    } else if claimed == computed {
        "valid"
    } else {
        "mismatch"
    };
    Some(ChecksumVerification {
        claimed: format!("0x{claimed:08X}"),
        computed: format!("0x{computed:08X}"),
        valid: claimed == computed && claimed != 0,
        status: status.to_owned(),
    })
}

fn parse_pe_exports(
    bytes: &[u8],
    directory_rva: u32,
    directory_size: u32,
    sections: &[PeSectionMap],
    size_of_headers: u32,
    report: &mut ExecutableReport,
) {
    let Some(offset) = pe_rva_to_offset(directory_rva, sections, size_of_headers) else {
        report
            .parse_warnings
            .push("PE export directory RVA cannot be mapped to file data".to_owned());
        return;
    };
    let Some(directory) = bytes.get(offset..offset.saturating_add(40)) else {
        report
            .parse_warnings
            .push("PE export directory is truncated".to_owned());
        return;
    };
    let functions_count = read_u32(directory, 20, true).unwrap_or(0) as usize;
    let names = read_u32(directory, 24, true).unwrap_or(0) as usize;
    let funcs_rva = read_u32(directory, 28, true).unwrap_or(0);
    let names_rva = read_u32(directory, 32, true).unwrap_or(0);
    let ords_rva = read_u32(directory, 36, true).unwrap_or(0);
    let Some(names_offset) = pe_rva_to_offset(names_rva, sections, size_of_headers) else {
        report
            .parse_warnings
            .push("PE export name table is unavailable".to_owned());
        return;
    };
    let funcs_offset = pe_rva_to_offset(funcs_rva, sections, size_of_headers);
    let ords_offset = pe_rva_to_offset(ords_rva, sections, size_of_headers);
    let count = names.min(MAX_EXPORTS);
    report.exports_truncated = names > count;
    for index in 0..count {
        let Some(name_rva) = read_u32(bytes, names_offset.saturating_add(index * 4), true) else {
            report
                .parse_warnings
                .push("PE export name table is truncated".to_owned());
            break;
        };
        let Some(name) = pe_rva_to_offset(name_rva, sections, size_of_headers)
            .and_then(|offset| read_c_string(bytes, offset, MAX_EXECUTABLE_STRING_BYTES))
        else {
            report
                .parse_warnings
                .push(format!("PE export name {index} is unavailable"));
            continue;
        };
        if let (Some(foff), Some(ooff)) = (funcs_offset, ords_offset)
            && let Some(func_idx) = read_u16(bytes, ooff.saturating_add(index * 2), true)
            && usize::from(func_idx) < functions_count
            && let Some(eat_rva) =
                read_u32(bytes, foff.saturating_add(usize::from(func_idx) * 4), true)
            && eat_rva >= directory_rva
            && eat_rva < directory_rva.saturating_add(directory_size)
            && let Some(fwd) = pe_rva_to_offset(eat_rva, sections, size_of_headers)
                .and_then(|fwd_off| read_c_string(bytes, fwd_off, MAX_EXECUTABLE_STRING_BYTES))
            && !fwd.is_empty()
        {
            report.forwarded_exports.push(ForwardedExport {
                name: name.clone(),
                forwarder: fwd,
            });
        }
        report.exports.push(name);
    }
}

fn pe_rva_to_offset(rva: u32, sections: &[PeSectionMap], size_of_headers: u32) -> Option<usize> {
    if rva < size_of_headers {
        return usize::try_from(rva).ok();
    }
    sections.iter().find_map(|section| {
        let span = section.virtual_size.max(section.raw_size);
        let delta = rva.checked_sub(section.virtual_address)?;
        if delta >= span || delta >= section.raw_size {
            return None;
        }
        usize::try_from(section.raw_offset.checked_add(delta)?).ok()
    })
}

fn pe_machine(machine: u16) -> String {
    match machine {
        0x014C => "x86",
        0x01C0 | 0x01C4 => "ARM",
        0x8664 => "x86-64",
        0xAA64 => "AArch64",
        0x5064 => "RISC-V 64",
        _ => return format!("unknown (0x{machine:04X})"),
    }
    .to_owned()
}

fn pe_subsystem(subsystem: u16) -> String {
    match subsystem {
        1 => "native",
        2 => "Windows GUI",
        3 => "Windows console",
        7 => "POSIX console",
        9 => "Windows CE GUI",
        10 => "EFI application",
        11 => "EFI boot service driver",
        12 => "EFI runtime driver",
        14 => "Xbox",
        16 => "Windows boot application",
        _ => return format!("unknown ({subsystem})"),
    }
    .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_pe_checksum_and_extracts_forwarded_exports() {
        let mut pe = vec![0_u8; 0x300];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664_u16.to_le_bytes());
        pe[0x86..0x88].copy_from_slice(&1_u16.to_le_bytes());
        pe[0x94..0x96].copy_from_slice(&240_u16.to_le_bytes());

        let opt = 0x98;
        pe[opt..opt + 2].copy_from_slice(&0x20B_u16.to_le_bytes());
        pe[opt + 60..opt + 64].copy_from_slice(&0x200_u32.to_le_bytes());
        pe[opt + 68..opt + 70].copy_from_slice(&3_u16.to_le_bytes());
        pe[opt + 108..opt + 112].copy_from_slice(&16_u32.to_le_bytes());

        // Export directory inside header bounds at 0x1A0..0x200
        let exp_rva = 0x1A0_u32;
        let exp_size = 0x60_u32;
        pe[opt + 112..opt + 116].copy_from_slice(&exp_rva.to_le_bytes());
        pe[opt + 116..opt + 120].copy_from_slice(&exp_size.to_le_bytes());

        let sec = opt + 240;
        pe[sec..sec + 8].copy_from_slice(b".text\0\0\0");
        pe[sec + 8..sec + 12].copy_from_slice(&0x100_u32.to_le_bytes());
        pe[sec + 12..sec + 16].copy_from_slice(&0x1000_u32.to_le_bytes());
        pe[sec + 16..sec + 20].copy_from_slice(&0x100_u32.to_le_bytes());
        pe[sec + 20..sec + 24].copy_from_slice(&0x200_u32.to_le_bytes());

        let exp = 0x1A0_usize;
        pe[exp + 20..exp + 24].copy_from_slice(&1_u32.to_le_bytes()); // NumberOfFunctions
        pe[exp + 24..exp + 28].copy_from_slice(&1_u32.to_le_bytes()); // NumberOfNames
        pe[exp + 28..exp + 32].copy_from_slice(&0x1C8_u32.to_le_bytes()); // AddressOfFunctions
        pe[exp + 32..exp + 36].copy_from_slice(&0x1CC_u32.to_le_bytes()); // AddressOfNames
        pe[exp + 36..exp + 40].copy_from_slice(&0x1D0_u32.to_le_bytes()); // AddressOfNameOrdinals
        pe[0x1C8..0x1CC].copy_from_slice(&0x1E4_u32.to_le_bytes()); // EAT -> inside [0x1A0..0x200)
        pe[0x1CC..0x1D0].copy_from_slice(&0x1D4_u32.to_le_bytes()); // Name RVA
        pe[0x1D0..0x1D2].copy_from_slice(&0_u16.to_le_bytes()); // Ordinal idx 0
        pe[0x1D4..0x1E0].copy_from_slice(b"FwdSleep\0\0\0\0");
        pe[0x1E4..0x1F3].copy_from_slice(b"KERNEL32.Sleep\0");

        // Set wrong non-zero checksum first -> mismatch
        pe[opt + 64..opt + 68].copy_from_slice(&0xDEAD_BEEF_u32.to_le_bytes());
        let bad = inspect_pe(&pe).unwrap().unwrap();
        assert_eq!(
            bad.checksum_verification.as_ref().unwrap().status,
            "mismatch"
        );
        assert_eq!(bad.forwarded_exports.len(), 1);
        assert_eq!(bad.forwarded_exports[0].name, "FwdSleep");
        assert_eq!(bad.forwarded_exports[0].forwarder, "KERNEL32.Sleep");

        // Patch computed checksum back in -> valid
        let computed = u32::from_str_radix(
            bad.checksum_verification
                .unwrap()
                .computed
                .trim_start_matches("0x"),
            16,
        )
        .unwrap();
        pe[opt + 64..opt + 68].copy_from_slice(&computed.to_le_bytes());
        let good = inspect_pe(&pe).unwrap().unwrap();
        assert_eq!(good.checksum_verification.unwrap().status, "valid");
    }

    #[test]
    fn parses_pe32_delay_load_imports_with_legacy_vas() {
        let mut pe = vec![0_u8; 0x380];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x014C_u16.to_le_bytes()); // x86
        pe[0x86..0x88].copy_from_slice(&1_u16.to_le_bytes());
        pe[0x94..0x96].copy_from_slice(&224_u16.to_le_bytes());

        let opt = 0x98;
        let image_base = 0x0040_0000_u32;
        pe[opt..opt + 2].copy_from_slice(&0x10B_u16.to_le_bytes()); // PE32
        pe[opt + 28..opt + 32].copy_from_slice(&image_base.to_le_bytes());
        pe[opt + 60..opt + 64].copy_from_slice(&0x200_u32.to_le_bytes());
        pe[opt + 68..opt + 70].copy_from_slice(&3_u16.to_le_bytes());
        pe[opt + 92..opt + 96].copy_from_slice(&16_u32.to_le_bytes());

        // DataDirectory[13] = Delay Import at opt + 96 + 13 * 8 = opt + 200
        pe[opt + 200..opt + 204].copy_from_slice(&0x1000_u32.to_le_bytes());
        pe[opt + 204..opt + 208].copy_from_slice(&64_u32.to_le_bytes());

        let sec = opt + 224;
        pe[sec..sec + 8].copy_from_slice(b".rdata\0\0");
        pe[sec + 8..sec + 12].copy_from_slice(&0x180_u32.to_le_bytes());
        pe[sec + 12..sec + 16].copy_from_slice(&0x1000_u32.to_le_bytes());
        pe[sec + 16..sec + 20].copy_from_slice(&0x180_u32.to_le_bytes());
        pe[sec + 20..sec + 24].copy_from_slice(&0x200_u32.to_le_bytes());

        // Section raw 0x200 = RVA 0x1000
        pe[0x200..0x204].copy_from_slice(&0_u32.to_le_bytes()); // grAttrs = 0 (VA)
        pe[0x204..0x208].copy_from_slice(&(image_base + 0x1040).to_le_bytes()); // szName
        pe[0x210..0x214].copy_from_slice(&(image_base + 0x1060).to_le_bytes()); // pINT
        pe[0x240..0x24C].copy_from_slice(b"WINHTTP.dll\0");
        pe[0x260..0x264].copy_from_slice(&(image_base + 0x1080).to_le_bytes());
        pe[0x280..0x282].copy_from_slice(&1_u16.to_le_bytes());
        pe[0x282..0x28E].copy_from_slice(b"WinHttpOpen\0");

        let report = inspect_pe(&pe).unwrap().unwrap();
        assert_eq!(report.delay_imports.len(), 1);
        assert_eq!(report.delay_imports[0].name, "WINHTTP.dll");
        assert_eq!(report.delay_imports[0].symbols, vec!["WinHttpOpen"]);
    }
}
