use borlandunmangler::{
    BorlandSymbol, CallingConvention, CvQualifiers, DecoratedSymbol, FunctionSignature,
    SymbolEntity, SymbolName, encode, parse, render, structured_output,
};

fn signature() -> FunctionSignature {
    FunctionSignature {
        parameters: Vec::new(),
        variadic: false,
        calling_convention: CallingConvention::Cdecl,
        qualifiers: CvQualifiers::default(),
        save_registers: false,
    }
}

fn empty_prefix_wrapper() -> BorlandSymbol {
    BorlandSymbol::Decorated(DecoratedSymbol {
        legacy_uppercase: false,
        scope: Vec::new(),
        name_discriminator: None,
        name: SymbolName::Identifier {
            name: "pass15_wrapped".to_owned(),
        },
        entity: SymbolEntity::EmptyPrefixWrapper {
            wrapped: Box::new(SymbolEntity::Data),
        },
    })
}

#[test]
fn producer_known_empty_prefix_wrapper_encodes_without_raw_fallback() {
    let ast = empty_prefix_wrapper();
    assert_eq!(encode(&ast).unwrap(), "@@pass15_wrapped");
    assert!(render(&ast).starts_with("__bcc32_empty_prefix_wrapper__"));

    let json = serde_json::to_string(&ast).unwrap();
    assert!(json.contains("empty_prefix_wrapper"));
    let decoded: BorlandSymbol = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, ast);
    assert_eq!(encode(&decoded).unwrap(), "@@pass15_wrapped");
}

#[test]
fn byte_parser_does_not_invent_empty_prefix_provenance() {
    let direct = BorlandSymbol::Decorated(DecoratedSymbol {
        legacy_uppercase: false,
        scope: vec![borlandunmangler::ScopeComponent::GlobalNamespace],
        name_discriminator: None,
        name: SymbolName::Identifier {
            name: "pass15_wrapped".to_owned(),
        },
        entity: SymbolEntity::Data,
    });
    let parsed = parse("@@pass15_wrapped").unwrap();
    assert_eq!(parsed, direct);
    assert_ne!(parsed, empty_prefix_wrapper());
    assert_eq!(encode(&parsed).unwrap(), "@@pass15_wrapped");
}

#[test]
fn empty_prefix_wrapper_can_wrap_a_function_encoding() {
    let ast = BorlandSymbol::Decorated(DecoratedSymbol {
        legacy_uppercase: false,
        scope: Vec::new(),
        name_discriminator: None,
        name: SymbolName::Identifier {
            name: "pass15_function".to_owned(),
        },
        entity: SymbolEntity::EmptyPrefixWrapper {
            wrapped: Box::new(SymbolEntity::Function(signature())),
        },
    });
    assert_eq!(encode(&ast).unwrap(), "@@pass15_function$qv");
    let output = structured_output(&ast);
    assert_eq!(output.schema_version, 19);
    assert_eq!(output.function.unwrap().explicit_parameter_count, 0);
    assert_eq!(
        output.c_declarator.is_some(),
        cfg!(feature = "c-declarator")
    );

    let ordinary = BorlandSymbol::Decorated(DecoratedSymbol {
        legacy_uppercase: false,
        scope: Vec::new(),
        name_discriminator: None,
        name: SymbolName::Identifier {
            name: "pass15_function".to_owned(),
        },
        entity: SymbolEntity::Function(signature()),
    });
    assert_eq!(encode(&ordinary).unwrap(), "@pass15_function$qv");
}

#[test]
fn empty_prefix_wrapper_rejects_impossible_wrapped_shapes() {
    let make = |name, wrapped| {
        BorlandSymbol::Decorated(DecoratedSymbol {
            legacy_uppercase: false,
            scope: Vec::new(),
            name_discriminator: None,
            name,
            entity: SymbolEntity::EmptyPrefixWrapper {
                wrapped: Box::new(wrapped),
            },
        })
    };

    assert!(encode(&make(SymbolName::Constructor, SymbolEntity::Data)).is_err());
    assert!(
        encode(&make(
            SymbolName::AnonymousCompilerSlot {
                index: None,
                provenance: borlandunmangler::CompilerSlotProvenance::CompilerGenerated,
            },
            SymbolEntity::Function(signature()),
        ))
        .is_err()
    );
    assert!(
        encode(&make(
            SymbolName::Identifier {
                name: "nested".to_owned(),
            },
            SymbolEntity::EmptyPrefixWrapper {
                wrapped: Box::new(SymbolEntity::Data),
            },
        ))
        .is_err()
    );
    assert!(
        encode(&make(
            SymbolName::Identifier {
                name: "helper".to_owned(),
            },
            SymbolEntity::TemplateStaticDataHelper {
                flavor: borlandunmangler::StaticDataHelperFlavor::Cf,
                wrapped: Box::new(SymbolEntity::Data),
            },
        ))
        .is_err()
    );
}
