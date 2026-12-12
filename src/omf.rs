use std::{collections::HashMap, fmt, ops::Range};

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OmfSymbol {
    pub name: String,
    pub record_type: u8,
    pub record_offset: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OmfError {
    pub offset: usize,
    pub message: String,
}

impl fmt::Display for OmfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OMF error at byte {}: {}", self.offset, self.message)
    }
}

impl std::error::Error for OmfError {}

/// Extracts symbol names directly from OMF objects or Borland OMF libraries.
/// Borland library padding is skipped using LIBHDR page size and MODEND module
/// boundaries. Some BCC32 records carry non-balancing checksum bytes, so record
/// structure—not checksum validity—is authoritative.
///
/// # Errors
///
/// Returns an error when a non-empty input does not contain a recognized,
/// complete OMF object or library envelope. Malformed archive dictionary data
/// is excluded by its LIBHDR offset.
#[allow(clippy::too_many_lines)]
pub fn extract_omf_symbols(input: &[u8]) -> Result<Vec<OmfSymbol>, OmfError> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    if !matches!(input.first(), Some(0x80 | 0x82 | 0xf0)) {
        return Err(OmfError {
            offset: 0,
            message: "input does not begin with an OMF module or library header".to_owned(),
        });
    }
    let mut symbols = Vec::new();
    let mut offset = 0usize;
    let is_library = input.first() == Some(&0xf0);
    let library = if is_library {
        Some(parse_library_header(input)?)
    } else {
        None
    };
    let mut saw_library_header = false;
    let mut saw_library_end = false;
    let mut in_module = false;
    let mut completed_module = false;
    let mut logical_names = vec![Vec::new()];
    let mut fixup_threads = FixupThreads::default();
    let mut fixup_data_context: Option<DataFixupContext> = None;
    let mut comdats = ComdatState::default();
    let library_page_size = library.map(|header| header.page_size);
    let scan_limit = library.map_or(input.len(), |header| header.dictionary_offset);
    while offset + 3 <= scan_limit {
        if !in_module && completed_module && input[offset..scan_limit].iter().all(|byte| *byte == 0)
        {
            break;
        }
        let record_type = input[offset];
        let length = usize::from(u16::from_le_bytes([input[offset + 1], input[offset + 2]]));
        let Some(end) = offset.checked_add(3 + length) else {
            return Err(OmfError {
                offset,
                message: "OMF record length overflows the input address space".to_owned(),
            });
        };
        if length == 0 || end > scan_limit {
            return Err(OmfError {
                offset,
                message: "truncated or zero-length OMF record".to_owned(),
            });
        }
        if !is_recognized_record(record_type) {
            return Err(OmfError {
                offset,
                message: format!("unknown or reserved OMF record type {record_type:#04x}"),
            });
        }
        if !in_module {
            let legal_module_start = matches!(record_type, 0x80 | 0x82)
                && !saw_library_end
                && (is_library || !completed_module);
            let legal_outside_module = legal_module_start
                || (record_type == 0xf0 && offset == 0 && is_library)
                || (record_type == 0xf1 && is_library && !saw_library_end);
            if !legal_outside_module {
                return Err(OmfError {
                    offset,
                    message: format!("OMF record type {record_type:#04x} occurs outside a module"),
                });
            }
        }
        if in_module && matches!(record_type, 0xf0 | 0xf1) {
            return Err(OmfError {
                offset,
                message: "library envelope record occurs inside an OMF module".to_owned(),
            });
        }
        let payload = &input[offset + 3..end - 1];
        if matches!(record_type, 0x80 | 0x82) {
            parse_module_header(payload, offset)?;
        }
        if matches!(record_type, 0x8a | 0x8b) {
            parse_module_end(payload, record_type, offset, fixup_threads)?;
        }
        if in_module {
            validate_non_symbol_record(
                payload,
                record_type,
                offset,
                &logical_names,
                &mut fixup_threads,
                fixup_data_context.as_ref(),
            )?;
        }
        let starts_module = matches!(record_type, 0x80 | 0x82) && !in_module;
        match record_type {
            0xf0 if offset == 0 && is_library => saw_library_header = true,
            0xf1 if is_library => {
                if end != scan_limit {
                    return Err(OmfError {
                        offset,
                        message: "LIBEND does not end at the LIBHDR dictionary offset".to_owned(),
                    });
                }
                saw_library_end = true;
            }
            0x80 | 0x82 if starts_module => in_module = true,
            0x8a | 0x8b if in_module => {
                in_module = false;
                completed_module = true;
            }
            _ => {}
        }
        if starts_module {
            logical_names.clear();
            logical_names.push(Vec::new());
            fixup_threads = FixupThreads::default();
            fixup_data_context = None;
            comdats = ComdatState::default();
        }
        if matches!(record_type, 0x96 | 0xca)
            && let Ok(names) = parse_lnames(payload, offset)
        {
            logical_names.extend(names);
        }
        let mut record_symbols = Vec::new();
        let parsed = if !in_module || matches!(record_type, 0x80 | 0x82 | 0x8a | 0x8b) {
            Ok(())
        } else {
            match record_type {
                0x88 => parse_comment_symbols(payload, record_type, offset, &mut record_symbols),
                0x8c | 0xb4 | 0xb5 => {
                    parse_extdefs(payload, record_type, offset, &mut record_symbols)
                }
                0x90 | 0x91 | 0xb6 | 0xb7 => {
                    parse_pubdefs(payload, record_type, offset, &mut record_symbols)
                }
                0xb0 | 0xb8 => parse_comdefs(payload, record_type, offset, &mut record_symbols),
                0xbc => parse_cextdefs(
                    payload,
                    record_type,
                    offset,
                    &logical_names,
                    &mut record_symbols,
                ),
                0xc2 | 0xc3 => parse_comdat(
                    payload,
                    record_type,
                    offset,
                    &logical_names,
                    &mut record_symbols,
                    &mut comdats,
                ),
                0xc4 | 0xc5 | 0xc8 | 0xc9 => parse_named_comdat_reference(
                    payload,
                    record_type,
                    offset,
                    &logical_names,
                    &mut record_symbols,
                    &mut comdats,
                ),
                0xc6 => parse_aliases(payload, record_type, offset, &mut record_symbols),
                _ => Ok(()),
            }
        };
        if parsed.is_ok() {
            symbols.extend(record_symbols);
            if matches!(record_type, 0xa0..=0xa3 | 0xc2 | 0xc3) {
                fixup_data_context = Some(parse_data_fixup_context(payload, record_type, offset)?);
            } else if !matches!(record_type, 0x9c | 0x9d) {
                fixup_data_context = None;
            }

            if !matches!(record_type, 0x9c | 0x9d | 0xc2 | 0xc3) {
                // FIXUPP records extend the immediately preceding COMDAT
                // block. Every other record ends that adjacency. NBKPAT is
                // validated before this reset.
                comdats.immediate_block = None;
            }
        } else {
            // Ignore malformed optional/name-bearing records while retaining
            // every independently valid module record.
            if !matches!(record_type, 0x9c | 0x9d) {
                fixup_data_context = None;
            }
            if !matches!(record_type, 0x9c | 0x9d) {
                comdats.immediate_block = None;
            }
        }
        offset = if matches!(record_type, 0x8a | 0x8b) {
            if let Some(page_size) = library_page_size {
                let aligned = end.div_ceil(page_size) * page_size;
                if aligned > scan_limit {
                    return Err(OmfError {
                        offset: end,
                        message: "module padding crosses the library dictionary".to_owned(),
                    });
                }
                if input[end..aligned].iter().any(|byte| *byte != 0) {
                    return Err(OmfError {
                        offset: end,
                        message: "non-null bytes occur in library module padding".to_owned(),
                    });
                }
                aligned
            } else {
                end
            }
        } else {
            end
        };
    }
    if offset < scan_limit && input[offset..scan_limit].iter().any(|byte| *byte != 0) {
        return Err(OmfError {
            offset,
            message: "non-padding bytes follow the final OMF record".to_owned(),
        });
    }
    let valid_envelope = if is_library {
        saw_library_header && saw_library_end && !in_module
    } else {
        completed_module && !in_module
    };
    if !valid_envelope {
        return Err(OmfError {
            offset: 0,
            message: "no complete recognized OMF object/library envelope".to_owned(),
        });
    }
    Ok(symbols)
}

#[derive(Clone, Copy)]
struct LibraryHeader {
    page_size: usize,
    dictionary_offset: usize,
}

#[derive(Clone, Copy, Default)]
struct FixupThreads {
    frame: [bool; 4],
    target: [bool; 4],
}

#[derive(Clone, Debug)]
struct DataFixupContext {
    /// Legal byte intervals, relative to the start of the encoded Data field.
    /// Iterated records deliberately omit every repeat/count control field.
    legal_ranges: Vec<Range<usize>>,
}

impl DataFixupContext {
    fn contains_location(&self, offset: usize, width: usize) -> bool {
        offset.checked_add(width).is_some_and(|end| {
            self.legal_ranges
                .iter()
                .any(|range| offset >= range.start && end <= range.end)
        })
    }
}

#[derive(Default)]
struct ComdatState {
    /// Local-bit choice for every COMDAT symbol already established in this module.
    established: HashMap<Vec<u8>, bool>,
    /// Symbol whose COMDAT/FIXUPP block is still immediately preceding.
    immediate_block: Option<Vec<u8>>,
}

fn parse_library_header(input: &[u8]) -> Result<LibraryHeader, OmfError> {
    if input.len() < 10 {
        return Err(OmfError {
            offset: 0,
            message: "truncated LIBHDR fields".to_owned(),
        });
    }
    let page_size = 3 + usize::from(u16::from_le_bytes([input[1], input[2]]));
    if !(16..=32_768).contains(&page_size) || !page_size.is_power_of_two() {
        return Err(OmfError {
            offset: 1,
            message: format!("illegal LIBHDR page size {page_size}"),
        });
    }
    if page_size > input.len() {
        return Err(OmfError {
            offset: 0,
            message: "truncated LIBHDR page".to_owned(),
        });
    }
    let dictionary_offset =
        usize::try_from(u32::from_le_bytes([input[3], input[4], input[5], input[6]])).map_err(
            |_| OmfError {
                offset: 3,
                message: "LIBHDR dictionary offset exceeds the host address space".to_owned(),
            },
        )?;
    if dictionary_offset < page_size
        || dictionary_offset > input.len()
        || dictionary_offset % 512 != 0
    {
        return Err(OmfError {
            offset: 3,
            message: "LIBHDR dictionary offset is unaligned or out of bounds".to_owned(),
        });
    }
    let dictionary_blocks = usize::from(u16::from_le_bytes([input[7], input[8]]));
    if dictionary_blocks == 0 {
        return Err(OmfError {
            offset: 7,
            message: "LIBHDR has no base dictionary blocks".to_owned(),
        });
    }
    let dictionary_end = dictionary_offset
        .checked_add(dictionary_blocks.saturating_mul(512))
        .ok_or_else(|| OmfError {
            offset: 7,
            message: "LIBHDR dictionary size overflows the host address space".to_owned(),
        })?;
    if dictionary_end > input.len() {
        return Err(OmfError {
            offset: 7,
            message: "LIBHDR base dictionary extends beyond the input".to_owned(),
        });
    }
    if input[9] & !1 != 0 {
        return Err(OmfError {
            offset: 9,
            message: "LIBHDR contains reserved flag bits".to_owned(),
        });
    }
    Ok(LibraryHeader {
        page_size,
        dictionary_offset,
    })
}

fn is_recognized_record(record_type: u8) -> bool {
    matches!(
        record_type,
        // Legacy Intel 8086 module records.
        0x6e
            | 0x70
            | 0x72
            | 0x74
            | 0x76
            | 0x78
            | 0x7a
            | 0x7c
            | 0x7e
            | 0x80
            | 0x82
            | 0x84
            | 0x86
            // TIS OMF. Odd partners exist only where the 32-bit form widens
            // record fields; reserved holes are deliberately absent.
            | 0x88
            | 0x8a
            | 0x8b
            | 0x8c
            | 0x8e
            | 0x90
            | 0x91
            | 0x92
            | 0x93
            | 0x94
            | 0x95
            | 0x96
            | 0x98
            | 0x99
            | 0x9a
            | 0x9c
            | 0x9d
            | 0xa0
            | 0xa1
            | 0xa2
            | 0xa3
            | 0xb0
            | 0xb2
            | 0xb3
            | 0xb4
            | 0xb5
            | 0xb6
            | 0xb7
            | 0xb8
            | 0xbc
            | 0xc2
            | 0xc3
            | 0xc4
            | 0xc5
            | 0xc6
            | 0xc8
            | 0xc9
            | 0xca
            | 0xcc
            | 0xce
            | 0xf0
            | 0xf1
    )
}

fn parse_comment_symbols(
    data: &[u8],
    record_type: u8,
    record_offset: usize,
    output: &mut Vec<OmfSymbol>,
) -> Result<(), OmfError> {
    let mut cursor = 0;
    let attributes = take_bytes(data, &mut cursor, 1, record_offset)?[0];
    if attributes & 0x3f != 0 {
        return Err(OmfError {
            offset: record_offset,
            message: "COMENT attributes contain reserved bits".to_owned(),
        });
    }
    let class = take_bytes(data, &mut cursor, 1, record_offset)?[0];
    if class != 0xa0 || cursor == data.len() {
        return Ok(());
    }
    let subtype = take_bytes(data, &mut cursor, 1, record_offset)?[0];
    match subtype {
        1 => {
            let ordinal = take_bytes(data, &mut cursor, 1, record_offset)?[0] != 0;
            let internal = take_name(data, &mut cursor, record_offset)?;
            require_nonempty_name(internal, record_offset + cursor)?;
            push_name(output, internal, record_type, record_offset);
            let module = take_name(data, &mut cursor, record_offset)?;
            require_nonempty_name(module, record_offset + cursor)?;
            if ordinal {
                take_bytes(data, &mut cursor, 2, record_offset)?;
            } else {
                let entry = take_name(data, &mut cursor, record_offset)?;
                // TIS IMPDEF: a zero-length entry name inherits the internal
                // name rather than defining an empty linker symbol.
                push_name(
                    output,
                    if entry.is_empty() { internal } else { entry },
                    record_type,
                    record_offset,
                );
            }
            require_end(data, cursor, record_offset)?;
        }
        2 => {
            let flags = take_bytes(data, &mut cursor, 1, record_offset)?[0];
            let exported = take_name(data, &mut cursor, record_offset)?;
            require_nonempty_name(exported, record_offset + cursor)?;
            let internal = take_name(data, &mut cursor, record_offset)?;
            push_name(output, exported, record_type, record_offset);
            // TIS EXPDEF: a zero-length internal name inherits the exported
            // name rather than defining an empty linker symbol.
            push_name(
                output,
                if internal.is_empty() {
                    exported
                } else {
                    internal
                },
                record_type,
                record_offset,
            );
            if flags & 0x80 != 0 {
                let ordinal = take_bytes(data, &mut cursor, 2, record_offset)?;
                if ordinal == [0, 0] {
                    return Err(OmfError {
                        offset: record_offset + cursor - 2,
                        message: "EXPDEF export ordinal may not be zero".to_owned(),
                    });
                }
            }
            require_end(data, cursor, record_offset)?;
        }
        _ => {}
    }
    Ok(())
}

fn parse_named_comdat_reference(
    data: &[u8],
    record_type: u8,
    record_offset: usize,
    names: &[Vec<u8>],
    output: &mut Vec<OmfSymbol>,
    comdats: &mut ComdatState,
) -> Result<(), OmfError> {
    let mut cursor = 0;
    let flags_or_location = take_bytes(data, &mut cursor, 1, record_offset)?[0];
    let valid_control = match record_type {
        0xc4 | 0xc5 => flags_or_location & !1 == 0,
        0xc8 => matches!(flags_or_location, 0 | 1),
        0xc9 => matches!(flags_or_location, 0..=2),
        _ => unreachable!("named COMDAT reference dispatcher controls record types"),
    };
    if !valid_control {
        return Err(OmfError {
            offset: record_offset,
            message: "reserved LINSYM flags or NBKPAT location type".to_owned(),
        });
    }
    let name_index = usize::from(take_index(data, &mut cursor, record_offset)?);
    let tuple_width = match record_type {
        0xc4 | 0xc9 => 4,
        0xc5 => 6,
        // The TIS NBKPAT widths are intentionally reversed from the usual
        // even/odd 16/32-bit convention: C8 uses two 32-bit fields and C9
        // uses two 16-bit fields.
        0xc8 => 8,
        _ => unreachable!("named COMDAT reference dispatcher controls record types"),
    };
    if !(data.len() - cursor).is_multiple_of(tuple_width) {
        return Err(OmfError {
            offset: record_offset + cursor,
            message: "truncated LINSYM/NBKPAT tuple".to_owned(),
        });
    }
    if name_index == 0 {
        return Ok(());
    }
    let name = names.get(name_index).ok_or_else(|| OmfError {
        offset: record_offset + cursor,
        message: "named COMDAT reference index is out of range".to_owned(),
    })?;
    if !comdats.established.contains_key(name) {
        return Err(OmfError {
            offset: record_offset,
            message: "LINSYM/NBKPAT refers to a COMDAT not established in this module".to_owned(),
        });
    }
    if matches!(record_type, 0xc8 | 0xc9)
        && comdats.immediate_block.as_deref() != Some(name.as_slice())
    {
        return Err(OmfError {
            offset: record_offset,
            message: "NBKPAT does not immediately follow its COMDAT/FIXUPP block".to_owned(),
        });
    }
    push_name(output, name, record_type, record_offset);
    Ok(())
}

fn parse_aliases(
    data: &[u8],
    record_type: u8,
    record_offset: usize,
    output: &mut Vec<OmfSymbol>,
) -> Result<(), OmfError> {
    let mut cursor = 0;
    while cursor < data.len() {
        let alias = take_name(data, &mut cursor, record_offset)?;
        let substitute = take_name(data, &mut cursor, record_offset)?;
        require_nonempty_name(alias, record_offset + cursor)?;
        require_nonempty_name(substitute, record_offset + cursor)?;
        push_name(output, alias, record_type, record_offset);
        push_name(output, substitute, record_type, record_offset);
    }
    Ok(())
}

fn parse_comdat(
    data: &[u8],
    record_type: u8,
    record_offset: usize,
    names: &[Vec<u8>],
    output: &mut Vec<OmfSymbol>,
    comdats: &mut ComdatState,
) -> Result<(), OmfError> {
    let mut cursor = 0;
    let flags = take_bytes(data, &mut cursor, 1, record_offset)?[0];
    let attributes = take_bytes(data, &mut cursor, 1, record_offset)?[0];
    let alignment = take_bytes(data, &mut cursor, 1, record_offset)?[0];
    let selection = attributes >> 4;
    let allocation = attributes & 0x0f;
    if flags & !0x0f != 0 || selection > 3 || allocation > 4 || alignment > 5 {
        return Err(OmfError {
            offset: record_offset,
            message: "COMDAT contains reserved flags, attributes, or alignment".to_owned(),
        });
    }
    let offset_width = if record_type & 1 == 0 { 2 } else { 4 };
    take_bytes(data, &mut cursor, offset_width, record_offset)?;
    take_index(data, &mut cursor, record_offset)?; // type index
    if attributes.trailing_zeros() >= 4 {
        take_index(data, &mut cursor, record_offset)?; // group
        let segment = take_index(data, &mut cursor, record_offset)?;
        if segment == 0 {
            take_bytes(data, &mut cursor, 2, record_offset)?; // frame
        }
    }
    let name_index = usize::from(take_index(data, &mut cursor, record_offset)?);
    let data_start = cursor;
    if data.len() - data_start > 1024 {
        return Err(OmfError {
            offset: record_offset + data_start,
            message: "COMDAT data exceeds 1024 encoded bytes".to_owned(),
        });
    }
    if flags & 0x02 != 0 {
        let _ = parse_lidata_blocks(data, &mut cursor, record_type, record_offset)?;
    }
    if name_index == 0 {
        return Ok(());
    }
    let name = names.get(name_index).ok_or_else(|| OmfError {
        offset: record_offset + cursor,
        message: "COMDAT name index is out of range".to_owned(),
    })?;
    let local = flags & 0x04 != 0;
    let continuation = flags & 0x01 != 0;
    match comdats.established.get(name) {
        None if continuation => {
            return Err(OmfError {
                offset: record_offset,
                message: "COMDAT continuation has no prior occurrence in this module".to_owned(),
            });
        }
        Some(previous_local) if *previous_local != local => {
            return Err(OmfError {
                offset: record_offset,
                message: "COMDAT local bit differs from an earlier occurrence".to_owned(),
            });
        }
        _ => {}
    }
    push_name(output, name, record_type, record_offset);
    comdats.established.entry(name.clone()).or_insert(local);
    comdats.immediate_block = Some(name.clone());
    Ok(())
}

fn parse_lnames(data: &[u8], base: usize) -> Result<Vec<Vec<u8>>, OmfError> {
    let mut cursor = 0;
    let mut names = Vec::new();
    while cursor < data.len() {
        names.push(take_name(data, &mut cursor, base)?.to_vec());
    }
    Ok(names)
}

fn parse_cextdefs(
    data: &[u8],
    record_type: u8,
    record_offset: usize,
    names: &[Vec<u8>],
    output: &mut Vec<OmfSymbol>,
) -> Result<(), OmfError> {
    let mut cursor = 0;
    while cursor < data.len() {
        let name_index = usize::from(take_index(data, &mut cursor, record_offset)?);
        take_index(data, &mut cursor, record_offset)?;
        if name_index == 0 {
            continue;
        }
        let name = names.get(name_index).ok_or_else(|| OmfError {
            offset: record_offset + cursor,
            message: "CEXTDEF name index is out of range".to_owned(),
        })?;
        push_name(output, name, record_type, record_offset);
    }
    Ok(())
}

fn parse_extdefs(
    data: &[u8],
    record_type: u8,
    record_offset: usize,
    output: &mut Vec<OmfSymbol>,
) -> Result<(), OmfError> {
    let mut cursor = 0;
    while cursor < data.len() {
        let name = take_name(data, &mut cursor, record_offset)?;
        require_nonempty_name(name, record_offset + cursor)?;
        take_index(data, &mut cursor, record_offset)?;
        push_name(output, name, record_type, record_offset);
    }
    Ok(())
}

fn parse_pubdefs(
    data: &[u8],
    record_type: u8,
    record_offset: usize,
    output: &mut Vec<OmfSymbol>,
) -> Result<(), OmfError> {
    let mut cursor = 0;
    let _group = take_index(data, &mut cursor, record_offset)?;
    let segment = take_index(data, &mut cursor, record_offset)?;
    if segment == 0 {
        take_bytes(data, &mut cursor, 2, record_offset)?;
    }
    let offset_width = if record_type & 1 == 0 { 2 } else { 4 };
    while cursor < data.len() {
        let name = take_name(data, &mut cursor, record_offset)?;
        require_nonempty_name(name, record_offset + cursor)?;
        take_bytes(data, &mut cursor, offset_width, record_offset)?;
        take_index(data, &mut cursor, record_offset)?;
        push_name(output, name, record_type, record_offset);
    }
    Ok(())
}

fn parse_comdefs(
    data: &[u8],
    record_type: u8,
    record_offset: usize,
    output: &mut Vec<OmfSymbol>,
) -> Result<(), OmfError> {
    let mut cursor = 0;
    while cursor < data.len() {
        let name = take_name(data, &mut cursor, record_offset)?;
        take_index(data, &mut cursor, record_offset)?;
        let kind = take_bytes(data, &mut cursor, 1, record_offset)?[0];
        match kind {
            0x01..=0x5f | 0x62 => take_leaf(data, &mut cursor, record_offset)?,
            0x61 => {
                take_leaf(data, &mut cursor, record_offset)?;
                take_leaf(data, &mut cursor, record_offset)?;
            }
            _ => {
                return Err(OmfError {
                    offset: record_offset + cursor - 1,
                    message: format!("reserved COMDEF data type {kind:#04x}"),
                });
            }
        }
        push_name(output, name, record_type, record_offset);
    }
    Ok(())
}

fn take_name<'a>(data: &'a [u8], cursor: &mut usize, base: usize) -> Result<&'a [u8], OmfError> {
    let length = usize::from(take_bytes(data, cursor, 1, base)?[0]);
    take_bytes(data, cursor, length, base)
}

fn take_index(data: &[u8], cursor: &mut usize, base: usize) -> Result<u16, OmfError> {
    let first = take_bytes(data, cursor, 1, base)?[0];
    if first & 0x80 == 0 {
        Ok(u16::from(first))
    } else {
        let second = take_bytes(data, cursor, 1, base)?[0];
        let index = (u16::from(first & 0x7f) << 8) | u16::from(second);
        if index < 0x80 {
            return Err(OmfError {
                offset: base + *cursor - 2,
                message: "noncanonical two-byte OMF index".to_owned(),
            });
        }
        Ok(index)
    }
}

fn take_leaf(data: &[u8], cursor: &mut usize, base: usize) -> Result<(), OmfError> {
    let lead = take_bytes(data, cursor, 1, base)?[0];
    let extra = match lead {
        0x00..=0x80 => 0,
        0x81 => 2,
        0x84 => 3,
        0x88 => 4,
        _ => {
            return Err(OmfError {
                offset: base + *cursor - 1,
                message: format!("reserved COMDEF numeric-leaf prefix {lead:#04x}"),
            });
        }
    };
    take_bytes(data, cursor, extra, base)?;
    Ok(())
}

fn parse_module_header(data: &[u8], base: usize) -> Result<(), OmfError> {
    let mut cursor = 0;
    take_name(data, &mut cursor, base)?;
    require_end(data, cursor, base)
}

fn require_nonempty_name(name: &[u8], offset: usize) -> Result<(), OmfError> {
    if name.is_empty() {
        Err(OmfError {
            offset,
            message: "OMF linker name may not be null".to_owned(),
        })
    } else {
        Ok(())
    }
}

#[allow(clippy::too_many_lines)]
fn validate_non_symbol_record(
    data: &[u8],
    record_type: u8,
    base: usize,
    logical_names: &[Vec<u8>],
    fixup_threads: &mut FixupThreads,
    fixup_data_context: Option<&DataFixupContext>,
) -> Result<(), OmfError> {
    let mut cursor = 0;
    match record_type {
        // Microsoft-compatible TYPDEF has one ignored count-name, EN=0, and
        // one complete NEAR or FAR communal leaf descriptor.
        0x8e => {
            take_name(data, &mut cursor, base)?;
            if take_bytes(data, &mut cursor, 1, base)?[0] != 0 {
                return Err(OmfError {
                    offset: base + cursor - 1,
                    message: "TYPDEF EN byte must be zero".to_owned(),
                });
            }
            match take_bytes(data, &mut cursor, 1, base)?[0] {
                0x62 => {
                    if !matches!(
                        take_bytes(data, &mut cursor, 1, base)?[0],
                        0x77 | 0x79 | 0x7b
                    ) {
                        return Err(OmfError {
                            offset: base + cursor - 1,
                            message: "TYPDEF NEAR variable type is reserved".to_owned(),
                        });
                    }
                    take_leaf(data, &mut cursor, base)?;
                }
                0x61 => {
                    if take_bytes(data, &mut cursor, 1, base)?[0] != 0x77 {
                        return Err(OmfError {
                            offset: base + cursor - 1,
                            message: "TYPDEF FAR variable type must be array".to_owned(),
                        });
                    }
                    take_leaf(data, &mut cursor, base)?;
                    if take_index(data, &mut cursor, base)? == 0 {
                        return Err(OmfError {
                            offset: base + cursor,
                            message: "TYPDEF FAR element type index may not be zero".to_owned(),
                        });
                    }
                }
                leaf => {
                    return Err(OmfError {
                        offset: base + cursor - 1,
                        message: format!("reserved TYPDEF leaf descriptor {leaf:#04x}"),
                    });
                }
            }
            require_end(data, cursor, base)?;
        }
        // LOCSYM has the exact PUBDEF layout but contributes debugger-local,
        // not linker-visible, names.
        0x92 | 0x93 => {
            parse_pubdefs(data, record_type, base, &mut Vec::new())?;
        }
        // LINNUM's tail is selected by an external debugger-style comment and
        // is intentionally opaque, but both base indices are mandatory.
        0x94 | 0x95 => {
            take_index(data, &mut cursor, base)?;
            take_index(data, &mut cursor, base)?;
        }
        0x98 | 0x99 => {
            let attributes = take_bytes(data, &mut cursor, 1, base)?[0];
            let alignment = attributes >> 5;
            let combination = (attributes >> 2) & 7;
            if alignment > 5 {
                return Err(OmfError {
                    offset: base,
                    message: "SEGDEF has a reserved alignment".to_owned(),
                });
            }
            if matches!(combination, 1 | 3) {
                return Err(OmfError {
                    offset: base,
                    message: "SEGDEF has a reserved combination".to_owned(),
                });
            }
            if alignment == 0 {
                take_bytes(data, &mut cursor, 3, base)?;
            }
            let length = take_bytes(
                data,
                &mut cursor,
                if record_type == 0x99 { 4 } else { 2 },
                base,
            )?;
            if attributes & 2 != 0 && length.iter().any(|byte| *byte != 0) {
                return Err(OmfError {
                    offset: base + cursor - length.len(),
                    message: "SEGDEF big bit requires an encoded length of zero".to_owned(),
                });
            }
            for position in 0..3 {
                let index = usize::from(take_index(data, &mut cursor, base)?);
                // BCC32 5.2 emits overlay index zero pervasively even though
                // TIS says all three indexes are nonzero. Segment and class
                // indexes remain mandatory; zero is the proven Borland
                // no-overlay sentinel for the ignored third field.
                if (index == 0 && position != 2) || index >= logical_names.len() {
                    return Err(OmfError {
                        offset: base + cursor,
                        message: "SEGDEF logical-name index is zero or out of range".to_owned(),
                    });
                }
            }
            require_end(data, cursor, base)?;
        }
        0x9a => {
            let group_name = usize::from(take_index(data, &mut cursor, base)?);
            if group_name == 0 || group_name >= logical_names.len() {
                return Err(OmfError {
                    offset: base,
                    message: "GRPDEF group-name index is zero or out of range".to_owned(),
                });
            }
            while cursor < data.len() {
                let component = take_bytes(data, &mut cursor, 1, base)?[0];
                if component != 0xff {
                    return Err(OmfError {
                        offset: base + cursor - 1,
                        message: "unsupported GRPDEF component descriptor".to_owned(),
                    });
                }
                if take_index(data, &mut cursor, base)? == 0 {
                    return Err(OmfError {
                        offset: base + cursor,
                        message: "GRPDEF segment index may not be zero".to_owned(),
                    });
                }
            }
        }
        0x9c | 0x9d => {
            parse_fixupp(data, record_type, base, fixup_threads, fixup_data_context)?;
        }
        0xa0..=0xa3 => {
            if take_index(data, &mut cursor, base)? == 0 {
                return Err(OmfError {
                    offset: base,
                    message: "LEDATA/LIDATA segment index may not be zero".to_owned(),
                });
            }
            take_bytes(
                data,
                &mut cursor,
                if record_type & 1 == 0 { 2 } else { 4 },
                base,
            )?;
            if matches!(record_type, 0xa2 | 0xa3) {
                let _ = parse_lidata_blocks(data, &mut cursor, record_type, base)?;
            } else if data.len() - cursor > 1024 {
                return Err(OmfError {
                    offset: base + cursor,
                    message: "LEDATA data exceeds 1024 bytes".to_owned(),
                });
            }
        }
        0xb2 | 0xb3 => {
            if take_index(data, &mut cursor, base)? == 0 {
                return Err(OmfError {
                    offset: base,
                    message: "BAKPAT segment index may not be zero".to_owned(),
                });
            }
            let location = take_bytes(data, &mut cursor, 1, base)?[0];
            let valid = matches!(location, 0 | 1 | 9) || (record_type == 0xb3 && location == 2);
            if !valid {
                return Err(OmfError {
                    offset: base + cursor - 1,
                    message: "BAKPAT has an invalid location type".to_owned(),
                });
            }
            let width = if record_type == 0xb3 { 8 } else { 4 };
            if !(data.len() - cursor).is_multiple_of(width) {
                return Err(OmfError {
                    offset: base + cursor,
                    message: "truncated BAKPAT tuple".to_owned(),
                });
            }
        }
        0xcc => {
            take_name(data, &mut cursor, base)?;
            require_end(data, cursor, base)?;
        }
        0xce => {
            let vendor = take_bytes(data, &mut cursor, 2, base)?;
            if vendor == [0, 0] {
                return Err(OmfError {
                    offset: base,
                    message: "VENDEXT vendor number zero is reserved".to_owned(),
                });
            }
        }
        _ => {}
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn parse_fixupp(
    data: &[u8],
    record_type: u8,
    base: usize,
    threads: &mut FixupThreads,
    data_context: Option<&DataFixupContext>,
) -> Result<(), OmfError> {
    let mut cursor = 0;
    let mut updated_threads = *threads;
    while cursor < data.len() {
        let lead = take_bytes(data, &mut cursor, 1, base)?[0];
        if lead & 0x80 == 0 {
            if lead & 0x20 != 0 {
                return Err(OmfError {
                    offset: base + cursor - 1,
                    message: "FIXUPP THREAD reserved bit is set".to_owned(),
                });
            }
            let frame_thread = lead & 0x40 != 0;
            let method = (lead >> 2) & 7;
            if frame_thread && matches!(method, 3 | 6 | 7) {
                return Err(OmfError {
                    offset: base + cursor - 1,
                    message: "FIXUPP THREAD has an invalid frame method".to_owned(),
                });
            }
            if !frame_thread && method > 2 {
                return Err(OmfError {
                    offset: base + cursor - 1,
                    message: "FIXUPP THREAD has an invalid target method".to_owned(),
                });
            }
            if method <= 2 {
                take_index(data, &mut cursor, base)?;
            }
            let thread_number = usize::from(lead & 3);
            if frame_thread {
                updated_threads.frame[thread_number] = true;
            } else {
                updated_threads.target[thread_number] = true;
            }
            continue;
        }

        let Some(data_context) = data_context else {
            return Err(OmfError {
                offset: base + cursor - 1,
                message: "FIXUP subrecord has no preceding LEDATA/LIDATA/COMDAT context".to_owned(),
            });
        };

        let location = (lead >> 2) & 0x0f;
        let legal_location =
            matches!(location, 0..=5) || (record_type == 0x9d && matches!(location, 9 | 11 | 13));
        if !legal_location {
            return Err(OmfError {
                offset: base + cursor - 1,
                message: "FIXUPP FIXUP has a reserved location".to_owned(),
            });
        }
        let low_offset = take_bytes(data, &mut cursor, 1, base)?[0];
        let data_offset = (usize::from(lead & 3) << 8) | usize::from(low_offset);
        let location_width = match location {
            0 | 4 => 1,
            1 | 2 | 5 => 2,
            3 | 9 | 13 => 4,
            11 => 6,
            _ => unreachable!("reserved locations were rejected above"),
        };
        if !data_context.contains_location(data_offset, location_width) {
            return Err(OmfError {
                offset: base + cursor - 2,
                message: "FIXUP location is outside legal encoded data bytes".to_owned(),
            });
        }
        let fix_data = take_bytes(data, &mut cursor, 1, base)?[0];
        if fix_data & 0x80 != 0 {
            let thread_number = usize::from((fix_data >> 4) & 3);
            if !updated_threads.frame[thread_number] {
                return Err(OmfError {
                    offset: base + cursor - 1,
                    message: format!("FIXUP references undefined frame thread {thread_number}"),
                });
            }
        } else {
            let frame_method = (fix_data >> 4) & 7;
            match frame_method {
                0..=2 => {
                    take_index(data, &mut cursor, base)?;
                }
                4 | 5 => {}
                _ => {
                    return Err(OmfError {
                        offset: base + cursor - 1,
                        message: "FIXUPP FIXUP has an invalid frame method".to_owned(),
                    });
                }
            }
        }
        let target_uses_thread = fix_data & 0x08 != 0;
        let no_displacement = fix_data & 0x04 != 0;
        if target_uses_thread {
            let thread_number = usize::from(fix_data & 3);
            if !updated_threads.target[thread_number] {
                return Err(OmfError {
                    offset: base + cursor - 1,
                    message: format!("FIXUP references undefined target thread {thread_number}"),
                });
            }
        } else {
            let target_method = (u8::from(no_displacement) << 2) | (fix_data & 3);
            if matches!(target_method, 3 | 7) {
                return Err(OmfError {
                    offset: base + cursor - 1,
                    message: "FIXUPP FIXUP has an invalid target method".to_owned(),
                });
            }
            take_index(data, &mut cursor, base)?;
        }
        if !no_displacement {
            take_bytes(
                data,
                &mut cursor,
                if record_type == 0x9d { 4 } else { 2 },
                base,
            )?;
        }
    }
    if cursor == 0 {
        return Err(OmfError {
            offset: base,
            message: "FIXUPP contains no subrecords".to_owned(),
        });
    }
    *threads = updated_threads;
    Ok(())
}

fn parse_lidata_blocks(
    data: &[u8],
    cursor: &mut usize,
    record_type: u8,
    base: usize,
) -> Result<Vec<Range<usize>>, OmfError> {
    let data_start = *cursor;
    let mut legal_ranges = Vec::new();
    let repeat_width = if record_type & 1 == 0 { 2 } else { 4 };
    if *cursor == data.len() {
        return Err(OmfError {
            offset: base + *cursor,
            message: "LIDATA contains no iterated data block".to_owned(),
        });
    }
    while *cursor < data.len() {
        // Each stack entry is the number of sibling blocks still to consume.
        // This models arbitrary legal nesting without recursion or stack risk.
        let mut pending = vec![1usize];
        while let Some(remaining) = pending.last_mut() {
            if *remaining == 0 {
                pending.pop();
                continue;
            }
            *remaining -= 1;
            take_bytes(data, cursor, repeat_width, base)?;
            let block_count_bytes = take_bytes(data, cursor, 2, base)?;
            let block_count = usize::from(u16::from_le_bytes([
                block_count_bytes[0],
                block_count_bytes[1],
            ]));
            if block_count == 0 {
                let byte_count = usize::from(take_bytes(data, cursor, 1, base)?[0]);
                let content_start = *cursor;
                take_bytes(data, cursor, byte_count, base)?;
                if byte_count != 0 {
                    legal_ranges
                        .push(content_start - data_start..content_start - data_start + byte_count);
                }
            } else {
                pending.push(block_count);
            }
        }
    }
    Ok(legal_ranges)
}

/// Replays just the already-validated record header and records the legal
/// encoded bytes addressable by a following FIXUPP. This never expands
/// iterated data, so hostile repeat counts cannot amplify memory or work.
fn parse_data_fixup_context(
    data: &[u8],
    record_type: u8,
    base: usize,
) -> Result<DataFixupContext, OmfError> {
    let mut cursor = 0;
    match record_type {
        0xa0..=0xa3 => {
            take_index(data, &mut cursor, base)?;
            take_bytes(
                data,
                &mut cursor,
                if record_type & 1 == 0 { 2 } else { 4 },
                base,
            )?;
            if matches!(record_type, 0xa2 | 0xa3) {
                let legal_ranges = parse_lidata_blocks(data, &mut cursor, record_type, base)?;
                Ok(DataFixupContext { legal_ranges })
            } else {
                Ok(DataFixupContext {
                    legal_ranges: std::iter::once(0..data.len() - cursor).collect(),
                })
            }
        }
        0xc2 | 0xc3 => {
            let flags = take_bytes(data, &mut cursor, 1, base)?[0];
            let attributes = take_bytes(data, &mut cursor, 1, base)?[0];
            take_bytes(data, &mut cursor, 1, base)?;
            take_bytes(
                data,
                &mut cursor,
                if record_type & 1 == 0 { 2 } else { 4 },
                base,
            )?;
            take_index(data, &mut cursor, base)?;
            if attributes.trailing_zeros() >= 4 {
                take_index(data, &mut cursor, base)?;
                let segment = take_index(data, &mut cursor, base)?;
                if segment == 0 {
                    take_bytes(data, &mut cursor, 2, base)?;
                }
            }
            take_index(data, &mut cursor, base)?;
            if flags & 0x02 != 0 {
                let legal_ranges = parse_lidata_blocks(data, &mut cursor, record_type, base)?;
                Ok(DataFixupContext { legal_ranges })
            } else {
                Ok(DataFixupContext {
                    legal_ranges: std::iter::once(0..data.len() - cursor).collect(),
                })
            }
        }
        _ => unreachable!("only data-bearing records create FIXUP context"),
    }
}

fn parse_module_end(
    data: &[u8],
    record_type: u8,
    base: usize,
    threads: FixupThreads,
) -> Result<(), OmfError> {
    let mut cursor = 0;
    let module_type = take_bytes(data, &mut cursor, 1, base)?[0];
    if module_type & 0x3e != 0 {
        return Err(OmfError {
            offset: base,
            message: "MODEND module type contains reserved bits".to_owned(),
        });
    }
    if module_type & 0x40 == 0 {
        return require_end(data, cursor, base);
    }

    let end_data = take_bytes(data, &mut cursor, 1, base)?[0];
    if end_data & 0x04 != 0 {
        return Err(OmfError {
            offset: base + cursor - 1,
            message: "MODEND start address sets the forbidden P bit".to_owned(),
        });
    }
    let frame_uses_thread = end_data & 0x80 != 0;
    let frame_method = (end_data >> 4) & 0x07;
    if frame_uses_thread {
        let thread_number = usize::from((end_data >> 4) & 3);
        if !threads.frame[thread_number] {
            return Err(OmfError {
                offset: base + cursor - 1,
                message: format!("MODEND references undefined frame thread {thread_number}"),
            });
        }
    } else {
        match frame_method {
            0..=2 => {
                take_index(data, &mut cursor, base)?;
            }
            4 | 5 => {}
            _ => {
                return Err(OmfError {
                    offset: base + cursor - 1,
                    message: format!("invalid MODEND frame method {frame_method}"),
                });
            }
        }
    }
    let target_uses_thread = end_data & 0x08 != 0;
    if target_uses_thread {
        let thread_number = usize::from(end_data & 3);
        if !threads.target[thread_number] {
            return Err(OmfError {
                offset: base + cursor - 1,
                message: format!("MODEND references undefined target thread {thread_number}"),
            });
        }
    } else {
        if end_data & 3 == 3 {
            return Err(OmfError {
                offset: base + cursor - 1,
                message: "MODEND start address has an invalid target method".to_owned(),
            });
        }
        take_index(data, &mut cursor, base)?;
    }
    let displacement_width = if record_type == 0x8b { 4 } else { 2 };
    take_bytes(data, &mut cursor, displacement_width, base)?;
    require_end(data, cursor, base)
}

fn require_end(data: &[u8], cursor: usize, base: usize) -> Result<(), OmfError> {
    if cursor == data.len() {
        Ok(())
    } else {
        Err(OmfError {
            offset: base + cursor,
            message: "unexpected trailing record payload".to_owned(),
        })
    }
}

fn take_bytes<'a>(
    data: &'a [u8],
    cursor: &mut usize,
    count: usize,
    base: usize,
) -> Result<&'a [u8], OmfError> {
    let end = cursor.checked_add(count).ok_or_else(|| OmfError {
        offset: base + *cursor,
        message: "record cursor overflow".to_owned(),
    })?;
    let bytes = data.get(*cursor..end).ok_or_else(|| OmfError {
        offset: base + *cursor,
        message: "truncated record".to_owned(),
    })?;
    *cursor = end;
    Ok(bytes)
}

fn push_name(output: &mut Vec<OmfSymbol>, name: &[u8], record_type: u8, offset: usize) {
    if !name.is_empty() && name.iter().all(|byte| (0x20..=0x7e).contains(byte)) {
        output.push(OmfSymbol {
            name: String::from_utf8_lossy(name).into_owned(),
            record_type,
            record_offset: offset,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::{ComdatState, parse_named_comdat_reference};

    #[test]
    fn malformed_named_reference_tail_is_rejected_even_for_index_zero() {
        for record_type in [0xc4, 0xc5, 0xc8, 0xc9] {
            assert!(
                parse_named_comdat_reference(
                    &[0, 0, 0xff],
                    record_type,
                    0,
                    &[Vec::new()],
                    &mut Vec::new(),
                    &mut ComdatState::default(),
                )
                .is_err(),
                "record {record_type:#04x} accepted a malformed zero-index tail"
            );
        }
    }
}
