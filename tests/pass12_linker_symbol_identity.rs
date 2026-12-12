use borlandunmangler::{
    BorlandSymbol, CallingConvention, DecoratedSymbol, FrontendTruncationProvenance,
    LinkerCompilerOptions, LinkerEmissionFormat, LinkerIdentifierKind, LinkerScopeState,
    LinkerSymbolContext, SymbolEntity, SymbolName, emit_bcc32_linker_name, encode, parse,
};

fn context(
    identifier_kind: LinkerIdentifierKind,
    is_function: bool,
    calling_convention: CallingConvention,
) -> LinkerSymbolContext {
    LinkerSymbolContext {
        emission_mode: 1,
        is_function,
        calling_convention,
        identifier_kind,
        ..Default::default()
    }
}

#[test]
fn terminal_template_identifier_is_structured_and_semantically_reencoded() {
    let encoded = "@%T$ti%";
    let symbol = parse(encoded).unwrap();
    let BorlandSymbol::Decorated(decorated) = &symbol else {
        panic!("expected a decorated template symbol");
    };
    assert!(matches!(
        decorated.name,
        SymbolName::Template { ref name, ref arguments }
            if name == "T" && arguments.len() == 1
    ));
    assert_eq!(encode(&symbol).unwrap(), encoded);

    let json = serde_json::to_string(&symbol).unwrap();
    assert!(json.contains(r#""kind":"template""#));
    let decoded: BorlandSymbol = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, symbol);
}

fn emit(
    raw: &str,
    symbol: &BorlandSymbol,
    context: LinkerSymbolContext,
) -> Result<Vec<u8>, borlandunmangler::EncodeError> {
    emit_bcc32_linker_name(
        raw,
        symbol,
        context,
        LinkerCompilerOptions::default(),
        LinkerEmissionFormat::OmfLengthPrefixed,
    )
}

#[test]
fn special_and_template_identifiers_require_their_exact_context_kind() {
    let cases = [
        (
            parse("@$vc1$B0$0$0$").unwrap(),
            LinkerIdentifierKind::VirtualThunk,
            true,
            CallingConvention::Cdecl,
        ),
        (
            parse("@$xt$i").unwrap(),
            LinkerIdentifierKind::TypedDescriptor,
            false,
            CallingConvention::Cdecl,
        ),
        (
            parse("@%T$ti%").unwrap(),
            LinkerIdentifierKind::Template,
            false,
            CallingConvention::Cdecl,
        ),
    ];
    for (symbol, expected_kind, is_function, convention) in cases {
        let result = emit("", &symbol, context(expected_kind, is_function, convention));
        assert!(result.is_ok(), "{expected_kind:?}: {result:?}");
        assert!(
            emit(
                "raw",
                &symbol,
                context(LinkerIdentifierKind::Ordinary, is_function, convention)
            )
            .is_err()
        );
    }

    let ordinary = parse("@ordinary$qv").unwrap();
    assert!(
        emit(
            "ordinary",
            &ordinary,
            context(
                LinkerIdentifierKind::VirtualThunk,
                true,
                CallingConvention::Cdecl
            )
        )
        .is_err()
    );
}

#[test]
fn compiler_slots_are_the_only_direct_symbols_with_empty_or_decimal_raw_names() {
    let empty = parse("@Derived@").unwrap();
    let empty_context = LinkerSymbolContext {
        scope: LinkerScopeState::Ordinary,
        identifier_kind: LinkerIdentifierKind::CompilerSlot,
        ..Default::default()
    };
    let output = emit("", &empty, empty_context).unwrap();
    assert_eq!(&output[1..], b"@Derived@");
    assert!(emit("different", &empty, empty_context).is_err());

    let numeric = parse("@Derived@3").unwrap();
    let output = emit("3", &numeric, empty_context).unwrap();
    assert_eq!(&output[1..], b"@Derived@3");
    assert!(emit("", &numeric, empty_context).is_err());

    let ordinary = parse("@ordinary$qv").unwrap();
    assert!(
        emit(
            "",
            &ordinary,
            context(
                LinkerIdentifierKind::Ordinary,
                true,
                CallingConvention::Cdecl
            )
        )
        .is_err()
    );
}

#[test]
fn rejects_non_builder_products_and_separate_upstream_helpers() {
    let invalid = [
        BorlandSymbol::Undecorated {
            text: "different".to_owned(),
        },
        BorlandSymbol::FrontendTruncated {
            retained_spelling: format!("@%T{}", "x".repeat(248)),
            provenance: FrontendTruncationProvenance::Bcc32Object,
        },
        parse("@@$cf$@object").unwrap(),
        parse("@Derived@$vsn").unwrap(),
    ];
    for symbol in invalid {
        let forced = LinkerSymbolContext {
            flags: 0x200,
            ..Default::default()
        };
        assert!(emit("raw", &symbol, forced).is_err());
    }
}

#[test]
fn ordinary_raw_identifier_relation_remains_exact() {
    let symbol = parse("@Scope@real$qv").unwrap();
    let ordinary_context = LinkerSymbolContext {
        emission_mode: 1,
        is_function: true,
        calling_convention: CallingConvention::Cdecl,
        scope: LinkerScopeState::Ordinary,
        identifier_kind: LinkerIdentifierKind::Ordinary,
        ..Default::default()
    };
    assert!(emit("real", &symbol, ordinary_context).is_ok());
    assert!(emit("different", &symbol, ordinary_context).is_err());
}

#[test]
fn direct_linker_scope_presence_must_match_the_semantic_ast() {
    let scoped = parse("@Pass13Scope@scoped_data").unwrap();
    let direct = LinkerSymbolContext {
        identifier_kind: LinkerIdentifierKind::Ordinary,
        ..Default::default()
    };
    assert!(emit("scoped_data", &scoped, direct).is_err());
    for scope in [LinkerScopeState::Ordinary, LinkerScopeState::ExemptMarker] {
        assert!(
            emit(
                "scoped_data",
                &scoped,
                LinkerSymbolContext { scope, ..direct }
            )
            .is_ok()
        );
    }

    let unscoped = parse("@ordinary$qv").unwrap();
    let unscoped_direct = context(
        LinkerIdentifierKind::Ordinary,
        true,
        CallingConvention::Cdecl,
    );
    assert!(emit("ordinary", &unscoped, unscoped_direct).is_ok());
    assert!(
        emit(
            "ordinary",
            &unscoped,
            LinkerSymbolContext {
                scope: LinkerScopeState::Ordinary,
                ..unscoped_direct
            },
        )
        .is_err()
    );
}

#[test]
fn owner_derived_scope_is_one_way_and_special_dispatch_remains_unconstrained() {
    let scoped = parse("@Pass13Scope@scoped_data").unwrap();
    for owner_context in [
        LinkerSymbolContext {
            symbol_class: 0x0e,
            identifier_kind: LinkerIdentifierKind::Ordinary,
            ..Default::default()
        },
        LinkerSymbolContext {
            flags: 0x200,
            identifier_kind: LinkerIdentifierKind::Ordinary,
            ..Default::default()
        },
    ] {
        assert!(emit("scoped_data", &scoped, owner_context).is_ok());
    }

    let unscoped = parse("@ordinary$qv").unwrap();
    for owner_context in [
        LinkerSymbolContext {
            symbol_class: 0x0e,
            is_function: true,
            calling_convention: CallingConvention::Cdecl,
            scope: LinkerScopeState::Ordinary,
            identifier_kind: LinkerIdentifierKind::Ordinary,
            ..Default::default()
        },
        LinkerSymbolContext {
            flags: 0x200,
            is_function: true,
            calling_convention: CallingConvention::Cdecl,
            scope: LinkerScopeState::ExemptMarker,
            identifier_kind: LinkerIdentifierKind::Ordinary,
            ..Default::default()
        },
    ] {
        assert!(emit("ordinary", &unscoped, owner_context).is_err());
    }

    let descriptor = parse("@$xt$i").unwrap();
    let descriptor_context = LinkerSymbolContext {
        scope: LinkerScopeState::Ordinary,
        identifier_kind: LinkerIdentifierKind::TypedDescriptor,
        ..Default::default()
    };
    assert!(emit("", &descriptor, descriptor_context).is_ok());
}

#[test]
fn bare_at_identifier_is_only_an_unscoped_data_semantic_product() {
    let symbol = parse("@plain").unwrap();
    let data = LinkerSymbolContext::default();
    assert!(emit("plain", &symbol, data).is_ok());

    assert!(
        emit(
            "plain",
            &symbol,
            LinkerSymbolContext {
                emission_mode: 0,
                is_function: true,
                calling_convention: CallingConvention::Cdecl,
                ..data
            },
        )
        .is_err()
    );
    for scope in [LinkerScopeState::Ordinary, LinkerScopeState::ExemptMarker] {
        assert!(emit("plain", &symbol, LinkerSymbolContext { scope, ..data },).is_err());
    }
}

#[test]
fn raw_selected_paths_still_require_a_valid_semantic_product() {
    let raw_context = LinkerSymbolContext {
        symbol_class: 0x10,
        ..Default::default()
    };

    // A valid raw-selected data symbol remains accepted.
    let valid = parse("@valid").unwrap();
    let output = emit("valid", &valid, raw_context).unwrap();
    assert_eq!(&output[1..], b"_valid");

    let invalid_shape = BorlandSymbol::Decorated(DecoratedSymbol {
        legacy_uppercase: false,
        scope: Vec::new(),
        name_discriminator: None,
        name: SymbolName::Constructor,
        entity: SymbolEntity::Data,
    });
    assert!(encode(&invalid_shape).is_err());
    assert!(emit("raw", &invalid_shape, raw_context).is_err());

    let invalid_identifier = BorlandSymbol::Decorated(DecoratedSymbol {
        legacy_uppercase: false,
        scope: Vec::new(),
        name_discriminator: None,
        name: SymbolName::Identifier {
            name: "bad@identifier".to_owned(),
        },
        entity: SymbolEntity::Data,
    });
    assert!(encode(&invalid_identifier).is_err());
    assert!(emit("bad@identifier", &invalid_identifier, raw_context).is_err());

    let mut invalid_convention = parse("@invalid_convention$qv").unwrap();
    let BorlandSymbol::Decorated(DecoratedSymbol {
        entity: SymbolEntity::Function(signature),
        ..
    }) = &mut invalid_convention
    else {
        unreachable!()
    };
    signature.calling_convention = CallingConvention::Interrupt;
    assert!(encode(&invalid_convention).is_err());
    assert!(
        emit(
            "invalid_convention",
            &invalid_convention,
            LinkerSymbolContext {
                is_function: true,
                calling_convention: CallingConvention::Interrupt,
                ..raw_context
            },
        )
        .is_err()
    );
}
