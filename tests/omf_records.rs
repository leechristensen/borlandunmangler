use borlandunmangler::extract_omf_symbols;

fn name(value: &str) -> Vec<u8> {
    let mut output = vec![u8::try_from(value.len()).unwrap()];
    output.extend_from_slice(value.as_bytes());
    output
}

fn record(kind: u8, payload: &[u8]) -> Vec<u8> {
    let length = u16::try_from(payload.len() + 1).unwrap();
    let [length_low, length_high] = length.to_le_bytes();
    let mut output = vec![kind, length_low, length_high];
    output.extend_from_slice(payload);
    let checksum = 0u8.wrapping_sub(output.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte)));
    output.push(checksum);
    output
}

fn append_record(module: &mut Vec<u8>, kind: u8, payload: &[u8]) {
    module.extend(record(kind, payload));
}

fn begin_library(page_size: usize) -> Vec<u8> {
    assert!(page_size.is_power_of_two());
    let mut library = vec![0u8; page_size];
    library[0] = 0xf0;
    library[1..3].copy_from_slice(&u16::try_from(page_size - 3).unwrap().to_le_bytes());
    library
}

fn finish_library(mut library: Vec<u8>) -> Vec<u8> {
    let dictionary_offset = (library.len() + 4).div_ceil(512) * 512;
    let libend_payload = vec![0; dictionary_offset - library.len() - 4];
    append_record(&mut library, 0xf1, &libend_payload);
    assert_eq!(library.len(), dictionary_offset);
    library[3..7].copy_from_slice(&u32::try_from(dictionary_offset).unwrap().to_le_bytes());
    library[7..9].copy_from_slice(&1u16.to_le_bytes());
    library.resize(dictionary_offset + 512, 0);
    library
}

#[test]
fn extracts_every_direct_name_bearing_record_layout() {
    let mut module = Vec::new();
    append_record(&mut module, 0x80, &name("module"));

    let mut extdef = name("@external$qv");
    extdef.push(0); // type index
    append_record(&mut module, 0x8c, &extdef);
    let mut lextdef = name("@local_external$qv");
    lextdef.push(0);
    append_record(&mut module, 0xb4, &lextdef);
    let mut lextdef_b5 = name("@local_external_b5$qv");
    lextdef_b5.push(0);
    append_record(&mut module, 0xb5, &lextdef_b5);

    let mut pubdef = vec![0, 1]; // group, segment
    pubdef.extend(name("@public$qv"));
    pubdef.extend([0, 0, 0]); // offset16, type index
    append_record(&mut module, 0x90, &pubdef);
    let mut lpubdef32 = vec![0, 1];
    lpubdef32.extend(name("@local_public$qv"));
    lpubdef32.extend([0, 0, 0, 0, 0]); // offset32, type index
    append_record(&mut module, 0xb7, &lpubdef32);

    let mut comdef = name("@common");
    comdef.extend([0, 0x62, 4]); // type index, near communal, size leaf
    append_record(&mut module, 0xb0, &comdef);
    let mut lcomdef = name("@local_common");
    lcomdef.extend([0, 0x62, 4]);
    append_record(&mut module, 0xb8, &lcomdef);

    let mut aliases = name("@alias");
    aliases.extend(name("@substitute"));
    append_record(&mut module, 0xc6, &aliases);
    append_record(&mut module, 0x8a, &[0]);

    let symbols = extract_omf_symbols(&module).unwrap();
    let actual = symbols
        .iter()
        .map(|symbol| (symbol.record_type, symbol.name.as_str()))
        .collect::<Vec<_>>();
    assert_eq!(
        actual,
        [
            (0x8c, "@external$qv"),
            (0xb4, "@local_external$qv"),
            (0xb5, "@local_external_b5$qv"),
            (0x90, "@public$qv"),
            (0xb7, "@local_public$qv"),
            (0xb0, "@common"),
            (0xb8, "@local_common"),
            (0xc6, "@alias"),
            (0xc6, "@substitute"),
        ]
    );
}

#[test]
fn pubdef_base_frame_depends_only_on_zero_segment_index() {
    let mut module = Vec::new();
    append_record(&mut module, 0x80, &name("module"));
    let mut public = vec![1, 0, 0x34, 0x12]; // group, zero segment, frame
    public.extend(name("@group_absolute"));
    public.extend([0, 0, 0]); // offset16, type index
    append_record(&mut module, 0x90, &public);
    append_record(&mut module, 0x8a, &[0]);
    assert_eq!(
        extract_omf_symbols(&module).unwrap()[0].name,
        "@group_absolute"
    );
}

#[test]
fn semantic_errors_drop_the_entire_name_bearing_record() {
    let mut module = Vec::new();
    append_record(&mut module, 0x80, &name("module"));

    let mut null_then_valid = vec![0, 0]; // illegal null EXTDEF + type index
    null_then_valid.extend(name("@must_not_leak"));
    null_then_valid.push(0);
    append_record(&mut module, 0x8c, &null_then_valid);

    append_record(&mut module, 0x96, &name("@indexed_must_not_leak"));
    append_record(&mut module, 0xc2, &[0x10, 0x11, 1, 0, 0, 0, 1]);
    append_record(&mut module, 0xc4, &[2, 1]);
    append_record(&mut module, 0xc8, &[3, 1]);

    let mut bad_comment = vec![1, 0xa0, 1, 0];
    bad_comment.extend(name("@comment_must_not_leak"));
    bad_comment.extend(name("supplier"));
    bad_comment.extend(name("entry"));
    append_record(&mut module, 0x88, &bad_comment);
    append_record(&mut module, 0x8a, &[0]);

    assert!(extract_omf_symbols(&module).unwrap().is_empty());
}

#[test]
fn validates_required_prefixes_and_reserved_module_bits() {
    for record_type in [
        0x8e, 0x92, 0x93, 0x94, 0x95, 0x98, 0x99, 0x9a, 0x9c, 0x9d, 0xa0, 0xa1, 0xa2, 0xa3, 0xb2,
        0xb3, 0xcc, 0xce,
    ] {
        let mut module = Vec::new();
        append_record(&mut module, 0x80, &name("module"));
        append_record(&mut module, record_type, &[]);
        append_record(&mut module, 0x8a, &[0]);
        assert!(
            extract_omf_symbols(&module).is_err(),
            "record {record_type:#04x}"
        );
    }

    let mut reserved_end = Vec::new();
    append_record(&mut reserved_end, 0x80, &name("module"));
    append_record(&mut reserved_end, 0x8a, &[0x20]);
    assert!(extract_omf_symbols(&reserved_end).is_err());
}

#[test]
fn extracts_import_export_and_indexed_comdat_names() {
    let mut module = Vec::new();
    append_record(&mut module, 0x80, &name("module"));

    let mut import_by_name = vec![0, 0xa0, 1, 0];
    import_by_name.extend(name("@import_internal$qv"));
    import_by_name.extend(name("SUPPLIER"));
    import_by_name.extend(name("export_entry"));
    append_record(&mut module, 0x88, &import_by_name);
    let mut import_same_name = vec![0, 0xa0, 1, 0];
    import_same_name.extend(name("@same_import$qv"));
    import_same_name.extend(name("SUPPLIER"));
    import_same_name.push(0); // empty entry name inherits the internal name
    append_record(&mut module, 0x88, &import_same_name);
    let mut import_by_ordinal = vec![0, 0xa0, 1, 1];
    import_by_ordinal.extend(name("@ordinal_import$qv"));
    import_by_ordinal.extend(name("SUPPLIER"));
    import_by_ordinal.extend([7, 0]);
    append_record(&mut module, 0x88, &import_by_ordinal);
    let mut export = vec![0, 0xa0, 2, 0];
    export.extend(name("public_export"));
    export.extend(name("@export_internal$qv"));
    append_record(&mut module, 0x88, &export);
    let mut export_same_name = vec![0, 0xa0, 2, 0];
    export_same_name.extend(name("same_export"));
    export_same_name.push(0); // empty internal name inherits the exported name
    append_record(&mut module, 0x88, &export_same_name);

    append_record(&mut module, 0x96, &name("@indexed_symbol$qv"));
    append_record(&mut module, 0xbc, &[1, 0]); // logical name, type index
    append_record(&mut module, 0xc2, &[0, 1, 0, 0, 0, 0, 1]);
    append_record(&mut module, 0xc8, &[0, 1]);
    append_record(&mut module, 0xc4, &[0, 1]);

    // LLNAMES contributes to the same logical-name index stream.
    append_record(&mut module, 0xca, &name("@local_indexed"));
    append_record(&mut module, 0xbc, &[2, 0]);
    append_record(&mut module, 0x8a, &[0]);

    let symbols = extract_omf_symbols(&module).unwrap();
    let actual = symbols
        .iter()
        .map(|symbol| (symbol.record_type, symbol.name.as_str()))
        .collect::<Vec<_>>();
    assert_eq!(
        actual,
        [
            (0x88, "@import_internal$qv"),
            (0x88, "export_entry"),
            (0x88, "@same_import$qv"),
            (0x88, "@same_import$qv"),
            (0x88, "@ordinal_import$qv"),
            (0x88, "public_export"),
            (0x88, "@export_internal$qv"),
            (0x88, "same_export"),
            (0x88, "same_export"),
            (0xbc, "@indexed_symbol$qv"),
            (0xc2, "@indexed_symbol$qv"),
            (0xc8, "@indexed_symbol$qv"),
            (0xc4, "@indexed_symbol$qv"),
            (0xbc, "@local_indexed"),
        ]
    );
}

#[test]
fn traverses_borland_library_modules_by_header_page_size() {
    let mut library = begin_library(32);

    for symbol in ["@first$qv", "@second$qv"] {
        append_record(&mut library, 0x80, &name("module"));
        let mut external = name(symbol);
        external.push(0);
        append_record(&mut library, 0x8c, &external);
        append_record(&mut library, 0x8a, &[0]);
        let aligned = library.len().div_ceil(32) * 32;
        library.resize(aligned, 0);
    }
    // BCC32 libraries contain legitimate records whose checksum byte does not
    // balance. Reproduce that condition in the first THEADR.
    library[32 + record(0x80, &name("module")).len() - 1] = 0x65;
    let library = finish_library(library);

    let names = extract_omf_symbols(&library)
        .unwrap()
        .into_iter()
        .map(|symbol| symbol.name)
        .collect::<Vec<_>>();
    assert_eq!(names, ["@first$qv", "@second$qv"]);
}

#[test]
fn rejected_logical_name_records_cannot_poison_indexed_consumers() {
    for (kind, consumer) in [
        (0xbc, vec![1, 0]),
        (0xc2, vec![0, 1, 0, 0, 0, 0, 1]),
        (0xc4, vec![0, 1]),
        (0xc8, vec![0, 1]),
    ] {
        let mut module = Vec::new();
        append_record(&mut module, 0x80, &name("module"));
        // The first entry is complete, but the second length overruns the
        // record. The whole LNAMES update must be discarded transactionally.
        append_record(&mut module, 0x96, b"\x03bad\x05x");
        append_record(&mut module, kind, &consumer);
        append_record(&mut module, 0x8a, &[0]);
        assert!(
            extract_omf_symbols(&module).unwrap().is_empty(),
            "record {kind:02x} resolved a name from rejected LNAMES"
        );
    }
}

#[test]
fn each_completed_module_resets_the_logical_name_index_stream() {
    let mut object = begin_library(32);
    for symbol in ["@first_indexed$qv", "@second_indexed$qv"] {
        append_record(&mut object, 0x80, &name("module"));
        append_record(&mut object, 0x96, &name(symbol));
        append_record(&mut object, 0xbc, &[1, 0]);
        append_record(&mut object, 0x8a, &[0]);
        object.resize(object.len().div_ceil(32) * 32, 0);
    }
    let object = finish_library(object);
    let names = extract_omf_symbols(&object)
        .unwrap()
        .into_iter()
        .map(|symbol| symbol.name)
        .collect::<Vec<_>>();
    assert_eq!(names, ["@first_indexed$qv", "@second_indexed$qv"]);
}

#[test]
fn rejects_concatenated_standalone_modules() {
    let mut object = Vec::new();
    for _ in 0..2 {
        append_record(&mut object, 0x80, &name("module"));
        append_record(&mut object, 0x8a, &[0]);
    }
    assert!(extract_omf_symbols(&object).is_err());
}

#[test]
fn reserved_logical_name_zero_never_becomes_an_empty_symbol() {
    for (kind, payload) in [
        (0xbc, vec![0, 0]),
        (0xc2, vec![0, 1, 0, 0, 0, 0, 0]),
        (0xc3, vec![0, 1, 0, 0, 0, 0, 0, 0, 0]),
        (0xc4, vec![0, 0]),
        (0xc5, vec![0, 0]),
        (0xc8, vec![0, 0]),
        (0xc9, vec![0, 0]),
    ] {
        let mut object = Vec::new();
        append_record(&mut object, 0x80, &name("module"));
        append_record(&mut object, kind, &payload);
        append_record(&mut object, 0x8a, &[0]);
        assert!(
            extract_omf_symbols(&object).unwrap().is_empty(),
            "record {kind:#04x} emitted reserved logical-name index zero"
        );
    }
}

#[test]
fn validates_library_header_end_marker_and_module_padding() {
    assert!(extract_omf_symbols(&record(0xf0, &[])).is_err());

    let mut illegal_page = begin_library(32);
    illegal_page[1..3].copy_from_slice(&28u16.to_le_bytes()); // total page size 31
    assert!(extract_omf_symbols(&illegal_page).is_err());

    let mut valid_empty = finish_library(begin_library(32));
    assert!(extract_omf_symbols(&valid_empty).is_ok());

    let mut unaligned_dictionary = valid_empty.clone();
    unaligned_dictionary[3..7].copy_from_slice(&513u32.to_le_bytes());
    assert!(extract_omf_symbols(&unaligned_dictionary).is_err());

    let mut truncated_dictionary = valid_empty.clone();
    truncated_dictionary[7..9].copy_from_slice(&2u16.to_le_bytes());
    assert!(extract_omf_symbols(&truncated_dictionary).is_err());

    let mut reserved_flags = valid_empty.clone();
    reserved_flags[9] = 2;
    assert!(extract_omf_symbols(&reserved_flags).is_err());

    valid_empty[32] = 0; // remove the required terminal LIBEND
    assert!(extract_omf_symbols(&valid_empty).is_err());

    let mut early_libend = finish_library(begin_library(32));
    early_libend[33..35].copy_from_slice(&1u16.to_le_bytes());
    assert!(extract_omf_symbols(&early_libend).is_err());

    let mut bad_padding = begin_library(32);
    append_record(&mut bad_padding, 0x80, &name("module"));
    append_record(&mut bad_padding, 0x8a, &[0]);
    let first_padding = bad_padding.len();
    bad_padding.resize(bad_padding.len().div_ceil(32) * 32, 0);
    bad_padding[first_padding] = 1;
    let bad_padding = finish_library(bad_padding);
    assert!(extract_omf_symbols(&bad_padding).is_err());
}

#[test]
fn requires_a_recognized_complete_object_or_library_envelope() {
    assert!(extract_omf_symbols(&[0xff, 1, 0, 0]).is_err());

    let incomplete = record(0x80, &name("module"));
    assert!(extract_omf_symbols(&incomplete).is_err());

    let mut complete = incomplete;
    append_record(&mut complete, 0x8a, &[0]);
    assert!(extract_omf_symbols(&complete).is_ok());
}

#[test]
fn rejects_unknown_reserved_and_post_modend_records() {
    for unknown_kind in [0x89, 0xb1, 0xff] {
        let mut embedded = Vec::new();
        append_record(&mut embedded, 0x80, &name("module"));
        append_record(&mut embedded, unknown_kind, &[]);
        append_record(&mut embedded, 0x8a, &[0]);
        assert!(
            extract_omf_symbols(&embedded).is_err(),
            "accepted embedded record {unknown_kind:#04x}"
        );

        let mut trailing = Vec::new();
        append_record(&mut trailing, 0x80, &name("module"));
        append_record(&mut trailing, 0x8a, &[0]);
        append_record(&mut trailing, unknown_kind, &[]);
        assert!(
            extract_omf_symbols(&trailing).is_err(),
            "accepted trailing record {unknown_kind:#04x}"
        );
    }

    let mut recognized_after_modend = Vec::new();
    append_record(&mut recognized_after_modend, 0x80, &name("module"));
    append_record(&mut recognized_after_modend, 0x8a, &[0]);
    append_record(&mut recognized_after_modend, 0x8c, &[]);
    assert!(extract_omf_symbols(&recognized_after_modend).is_err());

    let mut short_trailing = Vec::new();
    append_record(&mut short_trailing, 0x80, &name("module"));
    append_record(&mut short_trailing, 0x8a, &[0]);
    short_trailing.extend([1, 2]);
    assert!(extract_omf_symbols(&short_trailing).is_err());

    let mut zero_padding = Vec::new();
    append_record(&mut zero_padding, 0x80, &name("module"));
    append_record(&mut zero_padding, 0x8a, &[0]);
    zero_padding.extend([0; 9]);
    assert!(extract_omf_symbols(&zero_padding).is_ok());
}

#[test]
fn rejects_malformed_module_headers_and_ends() {
    let mut empty_header = record(0x80, &[]);
    append_record(&mut empty_header, 0x8a, &[0]);
    assert!(extract_omf_symbols(&empty_header).is_err());

    let mut trailing_header = Vec::new();
    append_record(&mut trailing_header, 0x80, b"\x01mX");
    append_record(&mut trailing_header, 0x8a, &[0]);
    assert!(extract_omf_symbols(&trailing_header).is_err());

    let mut empty_end = Vec::new();
    append_record(&mut empty_end, 0x80, &name("module"));
    append_record(&mut empty_end, 0x8a, &[]);
    assert!(extract_omf_symbols(&empty_end).is_err());

    let mut trailing_end = Vec::new();
    append_record(&mut trailing_end, 0x80, &name("module"));
    append_record(&mut trailing_end, 0x8a, &[0, 1]);
    assert!(extract_omf_symbols(&trailing_end).is_err());

    let mut truncated_start = Vec::new();
    append_record(&mut truncated_start, 0x80, &name("module"));
    append_record(&mut truncated_start, 0x8a, &[0x40, 0]);
    assert!(extract_omf_symbols(&truncated_start).is_err());

    let mut valid_start = Vec::new();
    append_record(&mut valid_start, 0x80, &name("module"));
    append_record(&mut valid_start, 0x8a, &[0x40, 0, 1, 1, 0, 0]);
    assert!(extract_omf_symbols(&valid_start).is_ok());

    let mut valid_start32_with_threads = Vec::new();
    append_record(&mut valid_start32_with_threads, 0x80, &name("module"));
    // Define target T0 and frame F0 before MODEND refers to them.
    append_record(&mut valid_start32_with_threads, 0x9d, &[0, 1, 0x40, 1]);
    append_record(
        &mut valid_start32_with_threads,
        0x8b,
        &[0x40, 0x88, 0, 0, 0, 0],
    );
    assert!(extract_omf_symbols(&valid_start32_with_threads).is_ok());

    let mut forbidden_p_bit = Vec::new();
    append_record(&mut forbidden_p_bit, 0x80, &name("module"));
    append_record(&mut forbidden_p_bit, 0x8a, &[0x40, 0x04]);
    assert!(extract_omf_symbols(&forbidden_p_bit).is_err());

    let mut invalid_frame_method = Vec::new();
    append_record(&mut invalid_frame_method, 0x80, &name("module"));
    append_record(&mut invalid_frame_method, 0x8a, &[0x40, 0x30, 1, 0, 0]);
    assert!(extract_omf_symbols(&invalid_frame_method).is_err());
}

#[test]
fn malformed_name_bearing_tails_emit_no_symbols() {
    let mut module = Vec::new();
    append_record(&mut module, 0x80, &name("module"));
    append_record(&mut module, 0x96, &name("@indexed$qv"));

    // A complete prefix followed by an incomplete line-number tuple.
    append_record(&mut module, 0xc4, &[0, 1, 0xff]);
    append_record(&mut module, 0xc5, &[0, 1, 0, 0, 0]);
    // NBKPAT C8 has 8-byte tuples; C9 has 4-byte tuples.
    append_record(&mut module, 0xc8, &[0, 1, 0]);
    append_record(&mut module, 0xc9, &[0, 1, 0]);
    // Reserved logical-name zero suppresses emission, but does not excuse a
    // malformed remainder of the record.
    append_record(&mut module, 0xc4, &[0, 0, 0xff]);
    append_record(&mut module, 0xc5, &[0, 0, 0xff]);
    append_record(&mut module, 0xc8, &[0, 0, 0xff]);
    append_record(&mut module, 0xc9, &[0, 0, 0xff]);

    let mut import = vec![0, 0xa0, 1, 0];
    import.extend(name("@import$qv"));
    import.extend(name("SUPPLIER"));
    import.extend(name("entry"));
    import.push(0xff);
    append_record(&mut module, 0x88, &import);

    let mut export = vec![0, 0xa0, 2, 0];
    export.extend(name("export"));
    export.extend(name("@export$qv"));
    export.push(0xff);
    append_record(&mut module, 0x88, &export);

    let mut invalid_leaf = name("@communal");
    invalid_leaf.extend([0, 0x62, 0x82]);
    append_record(&mut module, 0xb0, &invalid_leaf);
    let mut invalid_kind = name("@reserved_kind");
    invalid_kind.extend([0, 0x60, 1]);
    append_record(&mut module, 0xb0, &invalid_kind);
    append_record(&mut module, 0x8a, &[0]);

    assert!(extract_omf_symbols(&module).unwrap().is_empty());
}

#[test]
fn accepts_complete_linsym_nbkpats_and_all_comdef_leaf_widths() {
    let mut module = Vec::new();
    append_record(&mut module, 0x80, &name("module"));
    append_record(&mut module, 0x96, &name("@indexed$qv"));
    append_record(&mut module, 0xc2, &[0, 1, 0, 0, 0, 0, 1]);
    append_record(&mut module, 0xc4, &[0, 1, 1, 0, 2, 0]);
    append_record(&mut module, 0xc5, &[0, 1, 1, 0, 2, 0, 0, 0]);
    append_record(&mut module, 0xc2, &[1, 1, 0, 0, 0, 0, 1]);
    append_record(&mut module, 0xc8, &[0, 1, 0, 0, 0, 0, 1, 0, 0, 0]);
    append_record(&mut module, 0xc2, &[1, 1, 0, 0, 0, 0, 1]);
    append_record(&mut module, 0xc9, &[0, 1, 0, 0, 1, 0]);

    for (suffix, leaf) in [
        ("inline", vec![0x80]),
        ("word", vec![0x81, 1, 0]),
        ("three", vec![0x84, 1, 0, 0]),
        ("dword", vec![0x88, 1, 0, 0, 0]),
    ] {
        let mut communal = name(&format!("@leaf_{suffix}"));
        communal.extend([0, 0x62]);
        communal.extend(leaf);
        append_record(&mut module, 0xb0, &communal);
    }
    append_record(&mut module, 0x8a, &[0]);

    assert_eq!(extract_omf_symbols(&module).unwrap().len(), 11);
}

#[test]
fn null_comdef_name_is_legal_and_does_not_drop_later_tuples() {
    for record_type in [0xb0, 0xb8] {
        let mut module = Vec::new();
        append_record(&mut module, 0x80, &name("module"));
        let mut communal = vec![0, 0, 0x62, 1];
        communal.extend(name("@after_null"));
        communal.extend([0, 0x62, 1]);
        append_record(&mut module, record_type, &communal);
        append_record(&mut module, 0x8a, &[0]);
        let symbols = extract_omf_symbols(&module).unwrap();
        assert_eq!(symbols.len(), 1);
        assert_eq!(symbols[0].name, "@after_null");
    }
}

#[test]
fn validates_complete_fixupp_subrecords_for_16_and_32_bit_forms() {
    for (record_type, displacement) in [(0x9c, vec![0, 0]), (0x9d, vec![0, 0, 0, 0])] {
        let mut module = Vec::new();
        append_record(&mut module, 0x80, &name("module"));
        // Target thread T0 with index 1.
        append_record(&mut module, record_type, &[0, 1]);
        // A FIXUP applies to the nearest preceding data-bearing record.
        append_record(&mut module, 0xa0, &[1, 0, 0, 0]);
        // FIXUP: location 0, explicit F0/index 1, explicit T0/index 1,
        // followed by the width-specific displacement.
        let mut fixup = vec![0x80, 0, 0, 1, 1];
        fixup.extend(displacement);
        append_record(&mut module, record_type, &fixup);
        append_record(&mut module, 0x8a, &[0]);
        assert!(extract_omf_symbols(&module).is_ok());

        let mut truncated = Vec::new();
        append_record(&mut truncated, 0x80, &name("module"));
        append_record(&mut truncated, record_type, &[0x80]);
        append_record(&mut truncated, 0x8a, &[0]);
        assert!(extract_omf_symbols(&truncated).is_err());
    }
}

#[test]
fn fixupp_requires_defined_threads_and_a_preceding_data_context() {
    for record_type in [0x9c, 0x9d] {
        let displacement = if record_type == 0x9d {
            vec![0, 0, 0, 0]
        } else {
            vec![0, 0]
        };

        let mut no_data = Vec::new();
        append_record(&mut no_data, 0x80, &name("module"));
        let mut explicit = vec![0x80, 0, 0, 1, 1];
        explicit.extend(&displacement);
        append_record(&mut no_data, record_type, &explicit);
        append_record(&mut no_data, 0x8a, &[0]);
        assert!(extract_omf_symbols(&no_data).is_err());

        let mut interrupted_data = Vec::new();
        append_record(&mut interrupted_data, 0x80, &name("module"));
        append_record(&mut interrupted_data, 0xa0, &[1, 0, 0, 0]);
        append_record(&mut interrupted_data, 0x88, &[0, 0]);
        append_record(&mut interrupted_data, record_type, &explicit);
        append_record(&mut interrupted_data, 0x8a, &[0]);
        assert!(extract_omf_symbols(&interrupted_data).is_err());

        for undefined_fix_data in [0x80, 0x08] {
            let mut undefined = Vec::new();
            append_record(&mut undefined, 0x80, &name("module"));
            append_record(&mut undefined, 0xa0, &[1, 0, 0, 0]);
            let mut fixup = vec![0x80, 0, undefined_fix_data, 1];
            fixup.extend(&displacement);
            append_record(&mut undefined, record_type, &fixup);
            append_record(&mut undefined, 0x8a, &[0]);
            assert!(extract_omf_symbols(&undefined).is_err());
        }

        let mut valid = Vec::new();
        append_record(&mut valid, 0x80, &name("module"));
        // Target T0 and frame F0 definitions persist across unrelated records.
        append_record(&mut valid, record_type, &[0, 1, 0x40, 1]);
        append_record(&mut valid, 0x88, &[0, 0]);
        append_record(&mut valid, 0xa0, &[1, 0, 0, 0]);
        let mut threaded = vec![0x80, 0, 0x88];
        threaded.extend(&displacement);
        append_record(&mut valid, record_type, &threaded);
        append_record(&mut valid, 0x8a, &[0]);
        assert!(extract_omf_symbols(&valid).is_ok());

        let mut wrong_order = Vec::new();
        append_record(&mut wrong_order, 0x80, &name("module"));
        append_record(&mut wrong_order, 0xa0, &[1, 0, 0, 0]);
        let mut reference_before_definition = vec![0x80, 0, 0x08, 1];
        reference_before_definition.extend(&displacement);
        reference_before_definition.extend([0, 1]);
        append_record(&mut wrong_order, record_type, &reference_before_definition);
        append_record(&mut wrong_order, 0x8a, &[0]);
        assert!(extract_omf_symbols(&wrong_order).is_err());
    }
}

#[test]
fn fixup_thread_definitions_reset_at_each_library_module() {
    let mut library = begin_library(32);
    append_record(&mut library, 0x80, &name("first"));
    append_record(&mut library, 0x9c, &[0, 1]);
    append_record(&mut library, 0x8a, &[0]);
    library.resize(library.len().div_ceil(32) * 32, 0);

    append_record(&mut library, 0x80, &name("second"));
    append_record(&mut library, 0xa0, &[1, 0, 0, 0]);
    append_record(&mut library, 0x9c, &[0x80, 0, 0x08, 1, 0, 0]);
    append_record(&mut library, 0x8a, &[0]);
    library.resize(library.len().div_ceil(32) * 32, 0);

    assert!(extract_omf_symbols(&finish_library(library)).is_err());
}

fn explicit_fixup16(location: u8, data_offset: usize) -> Vec<u8> {
    assert!(data_offset < 1024);
    let [low, high] = u16::try_from(data_offset).unwrap().to_le_bytes();
    vec![
        0x80 | (location << 2) | high,
        low,
        0,
        1, // explicit frame segment 1
        1, // explicit target segment 1
        0,
        0, // displacement
    ]
}

fn explicit_fixup32(location: u8, data_offset: usize) -> Vec<u8> {
    assert!(data_offset < 1024);
    let [low, high] = u16::try_from(data_offset).unwrap().to_le_bytes();
    vec![0x80 | (location << 2) | high, low, 0, 1, 1, 0, 0, 0, 0]
}

#[test]
fn fixupp_locations_must_fit_the_preceding_encoded_data_bytes() {
    let module_with = |data_record: u8, data: &[u8], fixup: Vec<u8>| {
        let mut module = Vec::new();
        append_record(&mut module, 0x80, &name("module"));
        append_record(&mut module, data_record, data);
        append_record(
            &mut module,
            if data_record & 1 == 0 { 0x9c } else { 0x9d },
            &fixup,
        );
        append_record(&mut module, 0x8a, &[0]);
        module
    };

    // LEDATA has one actual data byte after its segment/offset header.
    let enumerated_data = [1, 0, 0, 0xaa];
    assert!(
        extract_omf_symbols(&module_with(0xa0, &enumerated_data, explicit_fixup16(0, 0))).is_ok()
    );
    assert!(
        extract_omf_symbols(&module_with(
            0xa0,
            &enumerated_data,
            explicit_fixup16(0, 1023)
        ))
        .is_err()
    );
    // A 16-bit location must fit completely, not merely begin in the body.
    assert!(
        extract_omf_symbols(&module_with(0xa0, &enumerated_data, explicit_fixup16(1, 0))).is_err()
    );

    // Encoded LIDATA body: repeat16, block-count16, byte-count8, one leaf byte.
    // The leaf is offset 5; offsets 0..=4 are forbidden control fields.
    let iterated_data = [1, 0, 0, 1, 0, 0, 0, 1, 0xaa];
    assert!(
        extract_omf_symbols(&module_with(0xa2, &iterated_data, explicit_fixup16(0, 5))).is_ok()
    );
    for forbidden in 0..=4 {
        assert!(
            extract_omf_symbols(&module_with(
                0xa2,
                &iterated_data,
                explicit_fixup16(0, forbidden),
            ))
            .is_err(),
            "accepted LIDATA control-field offset {forbidden}"
        );
    }

    // The 32-bit form uses a four-byte repeat count. Its first leaf begins at
    // encoded offset 7, and a four-byte Location=9 must fit wholly in it.
    let lidata32 = [
        1, 0, 0, 0, 0, // segment index and enumerated offset
        1, 0, 0, 0, 0, 0, 4, 0xaa, 0xbb, 0xcc, 0xdd,
    ];
    assert!(extract_omf_symbols(&module_with(0xa3, &lidata32, explicit_fixup32(9, 7))).is_ok());
    assert!(extract_omf_symbols(&module_with(0xa3, &lidata32, explicit_fixup32(9, 6))).is_err());

    // Iterated COMDAT uses the same encoded-block geometry, relative to its
    // own Data field, and must exclude all seven control bytes in C3 form.
    let mut iterated_comdat = vec![2, 1, 0, 0, 0, 0, 0, 0, 1];
    iterated_comdat.extend([1, 0, 0, 0, 0, 0, 4, 0xaa, 0xbb, 0xcc, 0xdd]);
    let comdat_module = |fixup: Vec<u8>| {
        let mut module = Vec::new();
        append_record(&mut module, 0x80, &name("module"));
        append_record(&mut module, 0x96, &name("@iterated"));
        append_record(&mut module, 0xc3, &iterated_comdat);
        append_record(&mut module, 0x9d, &fixup);
        append_record(&mut module, 0x8a, &[0]);
        module
    };
    assert!(extract_omf_symbols(&comdat_module(explicit_fixup32(9, 7))).is_ok());
    assert!(extract_omf_symbols(&comdat_module(explicit_fixup32(9, 0))).is_err());
}

#[test]
fn ledata_and_enumerated_comdat_enforce_exact_1024_byte_data_cap() {
    for (record_type, offset_width) in [(0xa0, 2usize), (0xa1, 4)] {
        let mut accepted = vec![1];
        accepted.resize(1 + offset_width, 0);
        accepted.resize(1 + offset_width + 1024, 0xaa);
        let mut module = Vec::new();
        append_record(&mut module, 0x80, &name("module"));
        append_record(&mut module, record_type, &accepted);
        append_record(&mut module, 0x8a, &[0]);
        assert!(extract_omf_symbols(&module).is_ok());

        accepted.push(0xaa);
        let mut rejected = Vec::new();
        append_record(&mut rejected, 0x80, &name("module"));
        append_record(&mut rejected, record_type, &accepted);
        append_record(&mut rejected, 0x8a, &[0]);
        assert!(extract_omf_symbols(&rejected).is_err());
    }

    for (record_type, offset_width) in [(0xc2, 2usize), (0xc3, 4)] {
        let make = |bytes: usize| {
            let mut payload = vec![0, 1, 0]; // flags, far-code allocation, alignment
            payload.resize(3 + offset_width, 0); // enumerated offset
            payload.extend([0, 1]); // type index zero, logical-name index one
            payload.resize(payload.len() + bytes, 0xaa);
            payload
        };
        for (bytes, expected_names) in [(1024, 1usize), (1025, 0)] {
            let mut module = Vec::new();
            append_record(&mut module, 0x80, &name("module"));
            append_record(&mut module, 0x96, &name("@bounded"));
            append_record(&mut module, record_type, &make(bytes));
            append_record(&mut module, 0x8a, &[0]);
            assert_eq!(extract_omf_symbols(&module).unwrap().len(), expected_names);
        }
    }
}

#[test]
fn iterated_comdat_caps_encoded_data_without_expanding_repeat_counts() {
    fn iterated_body(record_type: u8, encoded_size: usize) -> Vec<u8> {
        let repeat_width = if record_type == 0xc3 { 4 } else { 2 };
        let leaf_overhead = repeat_width + 3;
        let mut remaining = encoded_size;
        let mut output = Vec::with_capacity(encoded_size);
        while remaining != 0 {
            let content_size = (remaining - leaf_overhead).min(255);
            assert!(content_size != 0);
            if record_type == 0xc3 {
                output.extend(1u32.to_le_bytes());
            } else {
                output.extend(1u16.to_le_bytes());
            }
            output.extend(0u16.to_le_bytes());
            output.push(u8::try_from(content_size).unwrap());
            output.resize(output.len() + content_size, 0xaa);
            remaining -= leaf_overhead + content_size;
        }
        assert_eq!(output.len(), encoded_size);
        output
    }

    fn comdat(record_type: u8, name_index: u8, body: &[u8]) -> Vec<u8> {
        let mut payload = vec![2, 1, 0]; // iterated, far-code allocation, alignment
        payload.resize(3 + if record_type == 0xc3 { 4 } else { 2 }, 0);
        payload.extend([0, name_index]); // type index zero, logical-name index
        payload.extend(body);
        payload
    }

    for record_type in [0xc2, 0xc3] {
        for (encoded_size, expected_names) in [(1024, 1usize), (1025, 0)] {
            let mut module = Vec::new();
            append_record(&mut module, 0x80, &name("module"));
            append_record(&mut module, 0x96, &name("@iterated_bound"));
            append_record(
                &mut module,
                record_type,
                &comdat(record_type, 1, &iterated_body(record_type, encoded_size)),
            );
            append_record(&mut module, 0x8a, &[0]);
            assert_eq!(
                extract_omf_symbols(&module).unwrap().len(),
                expected_names,
                "record {record_type:#04x} accepted the wrong encoded boundary"
            );
        }

        // A tiny encoded block may describe more than 1024 logical bytes.
        // Validation must remain non-expanding and must not cap that result.
        let compact_expansion = if record_type == 0xc3 {
            let mut body = 1025u32.to_le_bytes().to_vec();
            body.extend([0, 0, 1, 0xaa]);
            body
        } else {
            let mut body = 1025u16.to_le_bytes().to_vec();
            body.extend([0, 0, 1, 0xaa]);
            body
        };
        let mut compact = Vec::new();
        append_record(&mut compact, 0x80, &name("module"));
        append_record(&mut compact, 0x96, &name("@compact_expansion"));
        append_record(
            &mut compact,
            record_type,
            &comdat(record_type, 1, &compact_expansion),
        );
        append_record(&mut compact, 0x8a, &[0]);
        assert_eq!(extract_omf_symbols(&compact).unwrap().len(), 1);

        // Index zero suppresses only symbol emission. A legal null-name
        // COMDAT still creates FIXUP geometry; an oversized one is dropped
        // transactionally and therefore cannot authorize a following FIXUP.
        for (encoded_size, accepted) in [(1024, true), (1025, false)] {
            let mut null_name = Vec::new();
            append_record(&mut null_name, 0x80, &name("module"));
            append_record(
                &mut null_name,
                record_type,
                &comdat(record_type, 0, &iterated_body(record_type, encoded_size)),
            );
            append_record(
                &mut null_name,
                if record_type == 0xc3 { 0x9d } else { 0x9c },
                &if record_type == 0xc3 {
                    explicit_fixup32(0, 7)
                } else {
                    explicit_fixup16(0, 5)
                },
            );
            append_record(&mut null_name, 0x8a, &[0]);
            assert_eq!(
                extract_omf_symbols(&null_name).is_ok(),
                accepted,
                "record {record_type:#04x} mishandled null-name transaction at {encoded_size}"
            );
        }
    }
}

#[test]
fn comdat_continuation_localness_and_named_associations_are_transactional() {
    let comdat = |flags: u8, name_index: u8| vec![flags, 1, 0, 0, 0, 0, name_index];

    // All three orphan forms are ignored and cannot leak their indexed name.
    for (kind, payload) in [(0xc2, comdat(1, 1)), (0xc4, vec![0, 1]), (0xc8, vec![0, 1])] {
        let mut module = Vec::new();
        append_record(&mut module, 0x80, &name("module"));
        append_record(&mut module, 0x96, &name("@orphan"));
        append_record(&mut module, kind, &payload);
        append_record(&mut module, 0x8a, &[0]);
        assert!(extract_omf_symbols(&module).unwrap().is_empty());
    }

    // A conflicting local bit is rejected without replacing established state;
    // the later consistent continuation and LINSYM still succeed.
    let mut consistent = Vec::new();
    append_record(&mut consistent, 0x80, &name("module"));
    append_record(&mut consistent, 0x96, &name("@same"));
    append_record(&mut consistent, 0xc2, &comdat(4, 1));
    append_record(&mut consistent, 0xc2, &comdat(0, 1));
    append_record(&mut consistent, 0xc2, &comdat(5, 1));
    append_record(&mut consistent, 0xc8, &[0, 1]);
    append_record(&mut consistent, 0xc4, &[0, 1]);
    append_record(&mut consistent, 0x8a, &[0]);
    let symbols = extract_omf_symbols(&consistent).unwrap();
    assert_eq!(
        symbols.iter().map(|s| s.record_type).collect::<Vec<_>>(),
        [0xc2, 0xc2, 0xc8, 0xc4]
    );

    // Any ordinary record interrupts NBKPAT adjacency, while FIXUPP extends it.
    let mut interrupted = Vec::new();
    append_record(&mut interrupted, 0x80, &name("module"));
    append_record(&mut interrupted, 0x96, &name("@block"));
    append_record(&mut interrupted, 0xc2, &comdat(0, 1));
    append_record(&mut interrupted, 0x88, &[0, 0]);
    append_record(&mut interrupted, 0xc8, &[0, 1]);
    append_record(&mut interrupted, 0x8a, &[0]);
    assert_eq!(extract_omf_symbols(&interrupted).unwrap().len(), 1);

    let mut through_fixup = Vec::new();
    append_record(&mut through_fixup, 0x80, &name("module"));
    append_record(&mut through_fixup, 0x96, &name("@block"));
    let mut data_comdat = comdat(0, 1);
    data_comdat.push(0xaa);
    append_record(&mut through_fixup, 0xc2, &data_comdat);
    append_record(&mut through_fixup, 0x9c, &explicit_fixup16(0, 0));
    append_record(&mut through_fixup, 0xc8, &[0, 1]);
    append_record(&mut through_fixup, 0x8a, &[0]);
    assert_eq!(extract_omf_symbols(&through_fixup).unwrap().len(), 2);

    // Neither occurrence nor adjacency state crosses a library module reset.
    let mut library = begin_library(32);
    append_record(&mut library, 0x80, &name("first"));
    append_record(&mut library, 0x96, &name("@reset"));
    append_record(&mut library, 0xc2, &comdat(0, 1));
    append_record(&mut library, 0x8a, &[0]);
    library.resize(library.len().div_ceil(32) * 32, 0);
    append_record(&mut library, 0x80, &name("second"));
    append_record(&mut library, 0x96, &name("@reset"));
    append_record(&mut library, 0xc2, &comdat(1, 1));
    append_record(&mut library, 0xc4, &[0, 1]);
    append_record(&mut library, 0xc8, &[0, 1]);
    append_record(&mut library, 0x8a, &[0]);
    library.resize(library.len().div_ceil(32) * 32, 0);
    assert_eq!(
        extract_omf_symbols(&finish_library(library)).unwrap().len(),
        1
    );
}

#[test]
fn modend_rejects_undefined_frame_and_target_threads() {
    for payload in [vec![0x40, 0x80, 1, 0, 0], vec![0x40, 0x48, 0, 0]] {
        let mut module = Vec::new();
        append_record(&mut module, 0x80, &name("module"));
        append_record(&mut module, 0x8a, &payload);
        assert!(extract_omf_symbols(&module).is_err());
    }
}

#[test]
fn rejects_reserved_fixupp_target_thread_method() {
    for record_type in [0x9c, 0x9d] {
        for method in 0..=2 {
            let mut valid = Vec::new();
            append_record(&mut valid, 0x80, &name("module"));
            append_record(&mut valid, record_type, &[method << 2, 1]);
            append_record(&mut valid, 0x8a, &[0]);
            assert!(extract_omf_symbols(&valid).is_ok());
        }

        let mut invalid = Vec::new();
        append_record(&mut invalid, 0x80, &name("module"));
        append_record(&mut invalid, record_type, &[3 << 2]);
        append_record(&mut invalid, 0x8a, &[0]);
        assert!(extract_omf_symbols(&invalid).is_err());
    }
}

#[test]
fn validates_modend_target_methods_and_thread_numbers() {
    for record_type in [0x8a, 0x8b] {
        let displacement = if record_type == 0x8b {
            vec![0, 0, 0, 0]
        } else {
            vec![0, 0]
        };

        for target_method in 0..=2 {
            let mut module = Vec::new();
            append_record(&mut module, 0x80, &name("module"));
            let mut module_end = vec![0x41, 0x40 | target_method, 1];
            module_end.extend(&displacement);
            append_record(&mut module, record_type, &module_end);
            assert!(extract_omf_symbols(&module).is_ok());
        }

        for target_thread in 0..=3 {
            let mut module = Vec::new();
            append_record(&mut module, 0x80, &name("module"));
            append_record(&mut module, 0x9c, &[target_thread, 1]);
            let mut module_end = vec![0x41, 0x48 | target_thread];
            module_end.extend(&displacement);
            append_record(&mut module, record_type, &module_end);
            assert!(extract_omf_symbols(&module).is_ok());
        }

        let mut invalid = Vec::new();
        append_record(&mut invalid, 0x80, &name("module"));
        let mut module_end = vec![0x41, 0x43, 1];
        module_end.extend(&displacement);
        append_record(&mut invalid, record_type, &module_end);
        assert!(extract_omf_symbols(&invalid).is_err());
    }
}

#[test]
fn grpdef_group_name_must_resolve_in_shared_logical_name_stream() {
    let mut valid = Vec::new();
    append_record(&mut valid, 0x80, &name("module"));
    append_record(&mut valid, 0x96, &name("segment"));
    append_record(&mut valid, 0xca, &name("group"));
    append_record(&mut valid, 0x98, &[0x20, 0, 0, 1, 1, 0]);
    append_record(&mut valid, 0x9a, &[2, 0xff, 1]);
    append_record(&mut valid, 0x8a, &[0]);
    assert!(extract_omf_symbols(&valid).is_ok());

    let mut invalid = Vec::new();
    append_record(&mut invalid, 0x80, &name("module"));
    append_record(&mut invalid, 0x96, &name("segment"));
    append_record(&mut invalid, 0xca, &name("group"));
    append_record(&mut invalid, 0x98, &[0x20, 0, 0, 1, 1, 0]);
    append_record(&mut invalid, 0x9a, &[3, 0xff, 1]);
    append_record(&mut invalid, 0x8a, &[0]);
    assert!(extract_omf_symbols(&invalid).is_err());
}

#[test]
fn validates_recursive_lidata_blocks_for_16_and_32_bit_forms() {
    for record_type in [0xa2, 0xa3] {
        let repeat = if record_type == 0xa3 {
            vec![1, 0, 0, 0]
        } else {
            vec![1, 0]
        };
        let mut nested = vec![1, 0, 0]; // segment index, offset16
        if record_type == 0xa3 {
            nested = vec![1, 0, 0, 0, 0]; // segment index, offset32
        }
        nested.extend(&repeat);
        nested.extend([1, 0]); // one nested block
        nested.extend(&repeat);
        nested.extend([0, 0, 2, b'A', b'B']);

        let mut module = Vec::new();
        append_record(&mut module, 0x80, &name("module"));
        append_record(&mut module, record_type, &nested);
        append_record(&mut module, 0x8a, &[0]);
        assert!(extract_omf_symbols(&module).is_ok());

        nested.pop();
        let mut truncated = Vec::new();
        append_record(&mut truncated, 0x80, &name("module"));
        append_record(&mut truncated, record_type, &nested);
        append_record(&mut truncated, 0x8a, &[0]);
        assert!(extract_omf_symbols(&truncated).is_err());
    }
}

#[test]
fn validates_typdef_and_segdef_domains_and_exact_tails() {
    let mut module = Vec::new();
    append_record(&mut module, 0x80, &name("module"));
    append_record(&mut module, 0x96, &[0, 0, 0]);
    append_record(&mut module, 0x8e, &[0, 0, 0x62, 0x77, 8]);
    append_record(&mut module, 0x8e, &[0, 0, 0x61, 0x77, 2, 1]);
    append_record(&mut module, 0x98, &[0x20, 1, 0, 1, 2, 3]);
    append_record(&mut module, 0x99, &[0x21, 1, 0, 0, 0, 1, 2, 3]);
    append_record(&mut module, 0x8a, &[0]);
    assert!(extract_omf_symbols(&module).is_ok());

    for payload in [
        vec![0, 0],                // TYPDEF missing leaf descriptor
        vec![0x24, 0, 0, 1, 2, 3], // reserved SEGDEF combination
        vec![0x20, 0, 0, 0, 0, 0], // zero SEGDEF name indexes
        vec![0x22, 1, 0, 1, 2, 3], // big bit with nonzero length
        vec![0x20, 0, 0, 1, 2, 4], // out-of-range LNAMES index
    ] {
        let record_type = if payload.first() == Some(&0) {
            0x8e
        } else {
            0x98
        };
        let mut invalid = Vec::new();
        append_record(&mut invalid, 0x80, &name("module"));
        append_record(&mut invalid, 0x96, &[0, 0, 0]);
        append_record(&mut invalid, record_type, &payload);
        append_record(&mut invalid, 0x8a, &[0]);
        assert!(extract_omf_symbols(&invalid).is_err());
    }
}

#[test]
fn validates_iterated_comdat_body_before_committing_its_name() {
    for record_type in [0xc2, 0xc3] {
        let mut prefix = vec![0x02, 0x11, 1]; // iterated, pick-any/far-code, byte align
        prefix.extend(if record_type == 0xc3 {
            vec![0, 0, 0, 0] // enumerated data offset32
        } else {
            vec![0, 0] // enumerated data offset16
        });
        prefix.extend([0, 1]); // type index, public-name index

        let mut valid_body = prefix.clone();
        valid_body.extend(if record_type == 0xc3 {
            vec![1, 0, 0, 0] // repeat count32
        } else {
            vec![1, 0] // repeat count16
        });
        valid_body.extend([0, 0, 2, b'A', b'B']); // leaf block

        let mut valid = Vec::new();
        append_record(&mut valid, 0x80, &name("module"));
        append_record(&mut valid, 0x96, &name("@valid_iterated_comdat"));
        append_record(&mut valid, record_type, &valid_body);
        append_record(&mut valid, 0x8a, &[0]);
        assert_eq!(
            extract_omf_symbols(&valid).unwrap()[0].name,
            "@valid_iterated_comdat"
        );

        let mut truncated = Vec::new();
        append_record(&mut truncated, 0x80, &name("module"));
        append_record(&mut truncated, 0x96, &name("@must_not_leak"));
        append_record(&mut truncated, record_type, &prefix);
        append_record(&mut truncated, 0x8a, &[0]);
        assert!(extract_omf_symbols(&truncated).unwrap().is_empty());
    }
}

#[test]
fn rejects_zero_expdef_ordinal_transactionally() {
    let mut invalid_export = vec![0, 0xa0, 2, 0x80];
    invalid_export.extend(name("@must_not_leak"));
    invalid_export.extend([0, 0, 0]); // inherited internal name, forbidden ordinal zero

    let mut valid_export = vec![0, 0xa0, 2, 0x80];
    valid_export.extend(name("@ordinal_one"));
    valid_export.extend([0, 1, 0]); // inherited internal name, ordinal one

    let mut module = Vec::new();
    append_record(&mut module, 0x80, &name("module"));
    append_record(&mut module, 0x88, &invalid_export);
    append_record(&mut module, 0x88, &valid_export);
    append_record(&mut module, 0x8a, &[0]);
    let names = extract_omf_symbols(&module)
        .unwrap()
        .into_iter()
        .map(|symbol| symbol.name)
        .collect::<Vec<_>>();
    assert_eq!(names, ["@ordinal_one", "@ordinal_one"]);
}

#[test]
fn rejects_noncanonical_two_byte_indexes_transactionally() {
    let mut module = Vec::new();
    append_record(&mut module, 0x80, &name("module"));

    let mut noncanonical = name("@must_not_leak");
    noncanonical.extend([0x80, 0x7f]); // value 127 must use its one-byte form
    append_record(&mut module, 0x8c, &noncanonical);

    let mut canonical_minimum = name("@canonical_128");
    canonical_minimum.extend([0x80, 0x80]);
    append_record(&mut module, 0x8c, &canonical_minimum);
    let mut canonical_maximum = name("@canonical_32767");
    canonical_maximum.extend([0xff, 0xff]);
    append_record(&mut module, 0x8c, &canonical_maximum);
    append_record(&mut module, 0x8a, &[0]);

    let names = extract_omf_symbols(&module)
        .unwrap()
        .into_iter()
        .map(|symbol| symbol.name)
        .collect::<Vec<_>>();
    assert_eq!(names, ["@canonical_128", "@canonical_32767"]);
}
