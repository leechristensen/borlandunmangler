use borlandunmangler::{
    BorlandSymbol, CallingConvention, CvQualifiers, DecoratedSymbol, FunctionSignature,
    LegacyLinkerCase, LegacyLinkerPrefix, LinkerCompilerOptions, LinkerEmissionFormat,
    LinkerNameProvenance, LinkerSymbolContext, PrimitiveType, SymbolEntity, SymbolName, Type,
    emit_bcc32_linker_name, encode, parse,
};

fn int_type() -> Type {
    Type::Primitive {
        primitive: PrimitiveType::Int,
    }
}

fn array_function(bound: u32) -> BorlandSymbol {
    BorlandSymbol::Decorated(DecoratedSymbol {
        legacy_uppercase: false,
        scope: Vec::new(),
        name_discriminator: None,
        name: SymbolName::Identifier {
            name: "array_bound".to_owned(),
        },
        entity: SymbolEntity::Function(FunctionSignature {
            parameters: vec![Type::Array {
                dimensions: vec![Some(u64::from(bound))],
                ty: Box::new(int_type()),
            }],
            variadic: false,
            calling_convention: CallingConvention::Cdecl,
            qualifiers: CvQualifiers::default(),
            save_registers: false,
        }),
    })
}

fn plain_legacy(identifier: &str) -> BorlandSymbol {
    BorlandSymbol::LegacyLinkerName {
        identifier: identifier.to_owned(),
        prefix: LegacyLinkerPrefix::None,
        case: LegacyLinkerCase::Preserve,
        parameter_slots: None,
        provenance: LinkerNameProvenance::Bcc32LegacyEmitter,
    }
}

#[test]
fn array_bounds_use_the_signed_spelling_of_the_raw_u32_word() {
    for (raw, spelling) in [
        (0x7fff_ffff, "2147483647"),
        (0x8000_0000, "-2147483648"),
        (0xffff_ffff, "-1"),
    ] {
        let expected = array_function(raw);
        let mangled = format!("@array_bound$qa{spelling}$i");
        assert_eq!(encode(&expected).unwrap(), mangled);

        let parsed = parse(&mangled).unwrap();
        assert_eq!(parsed, expected);
        let json = serde_json::to_string(&parsed).unwrap();
        let decoded: BorlandSymbol = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, expected);
        assert_eq!(encode(&decoded).unwrap(), mangled);
    }

    // These are valid unsigned decimal numbers but cannot be emitted by the
    // signed radix-10 runtime wrapper for either high-bit raw word.
    assert!(parse("@array_bound$qa2147483648$i").is_err());
    assert!(parse("@array_bound$qa4294967295$i").is_err());
}

#[test]
fn explicit_legacy_alias_formats_wrapped_parameter_bytes_as_signed() {
    for (slots, suffix) in [
        (0x1fff_ffff, "2147483644"),
        (0x2000_0000, "-2147483648"),
        (0x3fff_ffff, "-4"),
        (u32::MAX, "-4"),
    ] {
        let alias = BorlandSymbol::LegacyLinkerName {
            identifier: "real".to_owned(),
            prefix: LegacyLinkerPrefix::Underscore,
            case: LegacyLinkerCase::Preserve,
            parameter_slots: Some(slots),
            provenance: LinkerNameProvenance::Bcc32AlternateAliasBuilder,
        };
        assert_eq!(encode(&alias).unwrap(), format!("_real@{suffix}"));
    }
}

#[test]
fn linker_alias_builder_uses_the_same_signed_wrapping_boundaries() {
    let function = parse("@real$qqsv").unwrap();
    let options = LinkerCompilerOptions {
        use_ordinary_linker_name_mode: false,
        ..LinkerCompilerOptions::default()
    };
    for (hidden_nodes, suffix) in [
        (0x1fff_ffff, "2147483644"),
        (0x2000_0000, "-2147483648"),
        (0x3fff_ffff, "-4"),
    ] {
        let context = LinkerSymbolContext {
            emission_mode: 1,
            is_function: true,
            calling_convention: CallingConvention::Stdcall,
            hidden_skipped_parameter_nodes: hidden_nodes,
            ..LinkerSymbolContext::default()
        };
        let emitted = emit_bcc32_linker_name(
            "real",
            &function,
            context,
            options,
            LinkerEmissionFormat::OmfLengthPrefixed,
        )
        .unwrap();
        assert_eq!(&emitted[1..], format!("_real@{suffix}").as_bytes());
    }
}

#[test]
fn current_function_serial_uses_signed_radix_ten_word_formatting() {
    for (serial, prefix) in [
        (0x7fff_ffff, "2147483647"),
        (0x8000_0000, "-2147483648"),
        (0xffff_ffff, "-1"),
    ] {
        let symbol = BorlandSymbol::CurrentFunctionSerialLinkerName {
            serial,
            linker_name: Box::new(plain_legacy("real")),
            provenance: LinkerNameProvenance::Bcc32CurrentFunctionMetadata,
        };
        assert_eq!(encode(&symbol).unwrap(), format!("{prefix}real"));
        let json = serde_json::to_string(&symbol).unwrap();
        let decoded: BorlandSymbol = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, symbol);
        assert_eq!(encode(&decoded).unwrap(), format!("{prefix}real"));
    }
}
