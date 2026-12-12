use borlandunmangler::{
    BorlandSymbol, CallingConvention, CvQualifiers, DecoratedSymbol, ExceptionHelperTag,
    FunctionSignature, PrimitiveType, StaticDataHelperFlavor, SymbolEntity, SymbolName, Type,
    encode, function_summary, parse, render, structured_output,
};

fn signature() -> FunctionSignature {
    FunctionSignature {
        parameters: vec![Type::Primitive {
            primitive: PrimitiveType::Int,
        }],
        variadic: false,
        calling_convention: CallingConvention::Cdecl,
        qualifiers: CvQualifiers::default(),
        save_registers: false,
    }
}

fn helper(flavor: StaticDataHelperFlavor, wrapped: SymbolEntity) -> BorlandSymbol {
    BorlandSymbol::Decorated(DecoratedSymbol {
        legacy_uppercase: false,
        scope: Vec::new(),
        name_discriminator: None,
        name: SymbolName::Identifier {
            name: "pass16_exception_wrapper_probe".to_owned(),
        },
        entity: SymbolEntity::TemplateStaticDataHelper {
            flavor,
            wrapped: Box::new(wrapped),
        },
    })
}

#[test]
fn exception_helper_round_trips_the_complete_wrapped_function() {
    let mangled = "@_$TLA$@pass16_exception_wrapper_probe$qi";
    let expected = helper(
        StaticDataHelperFlavor::Exception {
            tag: ExceptionHelperTag::Tl,
            serial: 0,
        },
        SymbolEntity::Function(signature()),
    );
    let parsed = parse(mangled).unwrap();
    assert_eq!(parsed, expected);
    assert_eq!(encode(&parsed).unwrap(), mangled);

    let json = serde_json::to_string(&parsed).unwrap();
    let decoded: BorlandSymbol = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, parsed);
    assert_eq!(encode(&decoded).unwrap(), mangled);

    assert_eq!(
        function_summary(&parsed).unwrap().explicit_parameter_count,
        1
    );
    #[cfg(feature = "c-declarator")]
    assert!(borlandunmangler::c_declarator(&parsed).is_some());
    assert!(render(&parsed).contains("pass16_exception_wrapper_probe(int)"));
    assert_eq!(structured_output(&parsed).schema_version, 19);
}

#[test]
fn cf_helper_can_retain_the_complete_generic_wrapper_payload() {
    let mangled = "@@$cf$@pass16_exception_wrapper_probe$qi";
    let expected = helper(
        StaticDataHelperFlavor::Cf,
        SymbolEntity::Function(signature()),
    );
    assert_eq!(parse(mangled).unwrap(), expected);
    assert_eq!(encode(&expected).unwrap(), mangled);

    let data = helper(StaticDataHelperFlavor::Cf, SymbolEntity::Data);
    assert_eq!(
        encode(&data).unwrap(),
        "@@$cf$@pass16_exception_wrapper_probe"
    );
    assert_eq!(
        parse("@@$cf$@pass16_exception_wrapper_probe").unwrap(),
        data
    );
}

#[test]
fn helper_rejects_nested_and_special_wrapped_entities() {
    for wrapped in [
        SymbolEntity::TemplateStaticDataHelper {
            flavor: StaticDataHelperFlavor::Cf,
            wrapped: Box::new(SymbolEntity::Data),
        },
        SymbolEntity::EmptyPrefixWrapper {
            wrapped: Box::new(SymbolEntity::Data),
        },
        SymbolEntity::TypedDescriptor {
            described_type: Type::Primitive {
                primitive: PrimitiveType::Int,
            },
            qualifiers: CvQualifiers::default(),
            flavor: borlandunmangler::DescriptorFlavor::Type,
        },
    ] {
        assert!(encode(&helper(StaticDataHelperFlavor::Cf, wrapped)).is_err());
    }
}

#[test]
fn exception_helper_reverse_base26_covers_the_complete_u32_domain() {
    let cases = [
        // Largest six-digit value, then the first seven-digit value.
        (
            ExceptionHelperTag::Ch,
            308_915_775,
            "@_$CHZZZZZZ$@pass16_exception_wrapper_probe",
        ),
        (
            ExceptionHelperTag::Ect,
            308_915_776,
            "@_$ECTAAAAAAB$@pass16_exception_wrapper_probe",
        ),
        // BCC32 emits the base-26 digits least-significant first.
        (
            ExceptionHelperTag::Tl,
            u32::MAX,
            "@_$TLVXLRMXN$@pass16_exception_wrapper_probe",
        ),
    ];

    for (tag, serial, mangled) in cases {
        let expected = helper(
            StaticDataHelperFlavor::Exception { tag, serial },
            SymbolEntity::Data,
        );
        let parsed = parse(mangled).unwrap();
        assert_eq!(parsed, expected, "failed to recover {mangled}");
        assert_eq!(encode(&parsed).unwrap(), mangled);
    }

    let wrapped_function = helper(
        StaticDataHelperFlavor::Exception {
            tag: ExceptionHelperTag::Tl,
            serial: u32::MAX,
        },
        SymbolEntity::Function(signature()),
    );
    let function_name = "@_$TLVXLRMXN$@pass16_exception_wrapper_probe$qi";
    assert_eq!(parse(function_name).unwrap(), wrapped_function);
    assert_eq!(encode(&wrapped_function).unwrap(), function_name);

    // This canonical-looking reverse-base-26 spelling represents 26^7, which
    // is outside the producer's uint32 serial domain and must not be inferred
    // as an exception-helper wrapper.
    let overflow = parse("@_$TLAAAAAAAB$@pass16_exception_wrapper_probe").unwrap();
    assert!(!matches!(
        overflow,
        BorlandSymbol::Decorated(DecoratedSymbol {
            entity: SymbolEntity::TemplateStaticDataHelper { .. },
            ..
        })
    ));
}
