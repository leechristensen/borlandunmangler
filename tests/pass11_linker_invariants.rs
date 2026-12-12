use borlandunmangler::{
    CallingConvention, LinkerCompilerOptions, LinkerEmissionFormat, LinkerSymbolContext,
    emit_bcc32_linker_name, parse,
};

fn alternate_context(hidden_skipped_parameter_nodes: u32) -> LinkerSymbolContext {
    LinkerSymbolContext {
        emission_mode: 1,
        is_function: true,
        calling_convention: CallingConvention::Stdcall,
        hidden_skipped_parameter_nodes,
        ..LinkerSymbolContext::default()
    }
}

fn alternate_options() -> LinkerCompilerOptions {
    LinkerCompilerOptions {
        use_ordinary_linker_name_mode: false,
        ..LinkerCompilerOptions::default()
    }
}

#[test]
fn alternate_alias_counts_visible_and_hidden_parameter_nodes_with_u32_wrapping() {
    let no_parameters = parse("@real$qqsv").unwrap();
    let default_output = emit_bcc32_linker_name(
        "real",
        &no_parameters,
        alternate_context(0),
        alternate_options(),
        LinkerEmissionFormat::OmfLengthPrefixed,
    )
    .unwrap();
    assert_eq!(&default_output[1..], b"_real@0");

    let hidden_output = emit_bcc32_linker_name(
        "real",
        &no_parameters,
        alternate_context(3),
        alternate_options(),
        LinkerEmissionFormat::OmfLengthPrefixed,
    )
    .unwrap();
    assert_eq!(&hidden_output[1..], b"_real@12");

    let one_parameter = parse("@real$qqsi").unwrap();
    let wrapped_output = emit_bcc32_linker_name(
        "real",
        &one_parameter,
        alternate_context(u32::MAX),
        alternate_options(),
        LinkerEmissionFormat::OmfLengthPrefixed,
    )
    .unwrap();
    assert_eq!(&wrapped_output[1..], b"_real@0");
}

#[test]
fn rejects_raw_entity_and_calling_convention_contradictions() {
    let stdcall = parse("@real$qqsv").unwrap();
    assert!(
        emit_bcc32_linker_name(
            "different",
            &stdcall,
            alternate_context(0),
            alternate_options(),
            LinkerEmissionFormat::OmfLengthPrefixed,
        )
        .is_err()
    );

    let mut non_function = alternate_context(0);
    non_function.is_function = false;
    assert!(
        emit_bcc32_linker_name(
            "real",
            &stdcall,
            non_function,
            alternate_options(),
            LinkerEmissionFormat::OmfLengthPrefixed,
        )
        .is_err()
    );

    let cdecl = parse("@real$qv").unwrap();
    assert!(
        emit_bcc32_linker_name(
            "real",
            &cdecl,
            alternate_context(0),
            alternate_options(),
            LinkerEmissionFormat::OmfLengthPrefixed,
        )
        .is_err()
    );

    let data = parse("@Scope@real").unwrap();
    assert!(
        emit_bcc32_linker_name(
            "real",
            &data,
            alternate_context(0),
            alternate_options(),
            LinkerEmissionFormat::OmfLengthPrefixed,
        )
        .is_err()
    );
}

#[test]
fn special_names_do_not_require_an_invented_raw_identifier_relation() {
    let constructor = parse("@Owner@$bctr$qv").unwrap();
    let context = LinkerSymbolContext {
        // Constructor class scope is supplied through the owner-derived
        // flag-0x200 path, not the direct `symbol->scope` relation.
        flags: 0x200,
        is_function: true,
        calling_convention: CallingConvention::Cdecl,
        ..LinkerSymbolContext::default()
    };
    assert!(
        emit_bcc32_linker_name(
            "compiler_constructor_record",
            &constructor,
            context,
            LinkerCompilerOptions::default(),
            LinkerEmissionFormat::OmfLengthPrefixed,
        )
        .is_ok()
    );
}
