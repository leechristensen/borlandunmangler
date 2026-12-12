use borlandunmangler::{
    BorlandSymbol, CallingConvention, CompilerSlotFlavor, CvQualifiers, DecoratedSymbol,
    FrontendTruncationProvenance, FunctionSignature, IndirectionFamily, PrimitiveType,
    ScopeComponent, ShortenedNameProvenance, Signedness, SymbolEntity, SymbolName, Type, encode,
    parse, parse_bcc32_object_symbol, preserve_bcc32_frontend_truncated, reemit_lossless,
};

fn primitive(primitive: PrimitiveType) -> Type {
    Type::Primitive { primitive }
}

fn signature(parameters: Vec<Type>) -> FunctionSignature {
    FunctionSignature {
        parameters,
        variadic: false,
        calling_convention: CallingConvention::Cdecl,
        qualifiers: CvQualifiers::default(),
        save_registers: false,
    }
}

fn function(name: &str, parameters: Vec<Type>) -> BorlandSymbol {
    BorlandSymbol::Decorated(DecoratedSymbol {
        legacy_uppercase: false,
        scope: Vec::new(),
        name_discriminator: None,
        name: SymbolName::Identifier {
            name: name.to_owned(),
        },
        entity: SymbolEntity::Function(signature(parameters)),
    })
}

#[test]
fn rtti_disabled_empty_compiler_slots_are_structured_and_exact() {
    for mangled in ["@%Holder$ti%@", "@Derived@", "@Base@"] {
        let ast = parse(mangled).unwrap();
        let BorlandSymbol::Decorated(DecoratedSymbol {
            name: SymbolName::AnonymousCompilerSlot { index: None, .. },
            entity: SymbolEntity::Data,
            ..
        }) = &ast
        else {
            panic!("expected empty generated slot for {mangled}: {ast:#?}");
        };
        assert_eq!(encode(&ast).unwrap(), mangled);
        let json = serde_json::to_string(&ast).unwrap();
        assert_eq!(
            encode(&serde_json::from_str::<BorlandSymbol>(&json).unwrap()).unwrap(),
            mangled
        );
    }

    let ast = parse("@Derived@$vsn").unwrap();
    assert!(matches!(
        ast,
        BorlandSymbol::Decorated(DecoratedSymbol {
            name: SymbolName::AnonymousCompilerSlot { index: None, .. },
            entity: SymbolEntity::AnonymousCompilerSlot {
                flavor: CompilerSlotFlavor::Vsn
            },
            ..
        })
    ));
    assert_eq!(encode(&ast).unwrap(), "@Derived@$vsn");
}

#[test]
fn internal_ur_is_terminal_but_um_is_a_recursive_kind14_reference() {
    let ur = parse("@f$qur").unwrap();
    let BorlandSymbol::Decorated(DecoratedSymbol {
        entity: SymbolEntity::Function(ur_signature),
        ..
    }) = &ur
    else {
        panic!("expected function");
    };
    assert!(matches!(
        ur_signature.parameters.as_slice(),
        [Type::Primitive {
            primitive: PrimitiveType::InternalUr
        }]
    ));
    assert_eq!(encode(&ur).unwrap(), "@f$qur");

    assert!(parse("@f$qum").is_err());
    let um_int = parse("@f$qumi").unwrap();
    let BorlandSymbol::Decorated(DecoratedSymbol {
        entity: SymbolEntity::Function(signature),
        ..
    }) = &um_int
    else {
        panic!("expected function");
    };
    assert!(matches!(
        signature.parameters.as_slice(),
        [Type::Reference {
            indirection_family: IndirectionFamily::Kind14,
            ty,
            ..
        }] if matches!(ty.as_ref(), Type::Primitive { primitive: PrimitiveType::Int })
    ));
    assert_eq!(encode(&um_int).unwrap(), "@f$qumi");
}

#[test]
fn parser_rejects_noncanonical_modifier_and_convention_sequences() {
    for malformed in ["@f$qxxi", "@f$qwxui", "@f$quui", "@f$qqrqi"] {
        assert!(parse(malformed).is_err(), "accepted {malformed}");
    }
    for canonical in [
        "@canonical_prefixes$qxwuiui",
        "@canonical_fastcall$qqri",
        "@CanonicalCv@member$xwqv",
    ] {
        let ast = parse(canonical).unwrap();
        assert_eq!(encode(&ast).unwrap(), canonical);
    }
}

#[test]
fn ellipsis_is_only_an_argument_list_terminator() {
    // BCC32 emits `e` only from the function-argument-list writer.  It is not
    // a recursively encodable type, so accepting it through parse_type would
    // produce an AST that the encoder must reject.
    for malformed in ["@$xt$e", "@f$qqv$e", "@f$qpe"] {
        assert!(parse(malformed).is_err(), "accepted {malformed}");
    }

    for variadic in ["@f$qve", "@f$qie"] {
        let ast = parse(variadic).unwrap();
        assert_eq!(encode(&ast).unwrap(), variadic);
    }
}

#[test]
fn real_kind13_const_reference_remains_lossless() {
    // Emitted by BCC32 in the TribesRebirth OMF corpus. The second parameter's
    // `mx` is a kind-0x13 reference carrying the const qualifier.
    let mangled = "@TMenu@DeepCopy$qm5TMenumx5TMenuii";
    let ast = parse(mangled).unwrap();
    assert_eq!(
        ast.to_string(),
        "TMenu::DeepCopy(TMenu&,const TMenu&,int,int)"
    );
    assert_eq!(encode(&ast).unwrap(), mangled);

    let json = serde_json::to_string(&ast).unwrap();
    let reparsed: BorlandSymbol = serde_json::from_str(&json).unwrap();
    assert_eq!(encode(&reparsed).unwrap(), mangled);
}

#[test]
fn kind14_indirections_reject_direct_cv_that_bcc32_does_not_emit() {
    for malformed in [
        "@f$qupxi",
        "@f$qupwi",
        "@f$qumxi",
        "@f$qumwi",
        "@$xt$umx5TMenu",
    ] {
        assert!(parse(malformed).is_err(), "accepted {malformed}");
    }

    let qualified = |is_const, is_volatile| {
        Box::new(Type::Qualified {
            qualifiers: CvQualifiers {
                is_const,
                is_volatile,
            },
            ty: Box::new(primitive(PrimitiveType::Int)),
        })
    };
    let impossible_pointer = Type::Pointer {
        ty: qualified(true, false),
        indirection_family: IndirectionFamily::Kind14,
        equality_identity: borlandunmangler::PointerTypeEqualityIdentity::Known {
            non_emitted_qualifier_bits: 0,
        },
    };
    let impossible_reference = Type::Reference {
        ty: qualified(false, true),
        indirection_family: IndirectionFamily::Kind14,
        equality_identity: borlandunmangler::PointerTypeEqualityIdentity::Known {
            non_emitted_qualifier_bits: 0,
        },
    };
    for impossible in [impossible_pointer, impossible_reference] {
        assert!(encode(&function("kind14_cv", vec![impossible])).is_err());
    }

    // A following kind-0x11 node may still emit its own qualifier bits.
    let nested = parse("@f$qumpxi").unwrap();
    assert_eq!(encode(&nested).unwrap(), "@f$qumpxi");
}

#[test]
fn parser_rejects_noncanonical_numeric_spellings() {
    for malformed in [
        "@f$qpa01$i",
        "@f$qpa00$i",
        "@%N$ii$01%@x",
        "@%N$ji$0%@x",
        "@C@01foo",
    ] {
        assert!(parse(malformed).is_err(), "accepted {malformed}");
    }
    for canonical in [
        "@canonical_array$qpa1$i",
        "@%CanonicalInt$ii$1%@value",
        "@%CanonicalWide$jj$%@value",
    ] {
        let ast = parse(canonical).unwrap();
        assert_eq!(encode(&ast).unwrap(), canonical);
    }
}

#[test]
fn irreversible_classification_validates_shape_and_requires_object_provenance() {
    let invalid_digest = format!("@{}!!!!", "A".repeat(250));
    assert_eq!(invalid_digest.len(), 255);
    assert!(parse(&invalid_digest).is_err());

    let valid_digest = format!("@{}zzwq", "A".repeat(250));
    let BorlandSymbol::CompilerShortened { provenance, .. } = parse(&valid_digest).unwrap() else {
        panic!("expected shortened shape");
    };
    assert_eq!(provenance, ShortenedNameProvenance::DigestShape);
    let BorlandSymbol::CompilerShortened { provenance, .. } =
        parse_bcc32_object_symbol(&valid_digest).unwrap()
    else {
        panic!("expected shortened object symbol");
    };
    assert_eq!(provenance, ShortenedNameProvenance::Bcc32Object);

    let truncated = format!("@%T{}", "A".repeat(248));
    assert_eq!(truncated.len(), 251);
    assert!(parse(&truncated).is_err());
    assert!(parse_bcc32_object_symbol(&truncated).is_err());
    let ast = preserve_bcc32_frontend_truncated(&truncated).unwrap();
    assert!(matches!(
        ast,
        BorlandSymbol::FrontendTruncated {
            provenance: FrontendTruncationProvenance::Bcc32Object,
            ..
        }
    ));
    assert_eq!(reemit_lossless(&ast).unwrap(), truncated);

    for invalid_assertion in [
        format!("@%T{}", "A".repeat(247)),
        format!("@%Z{}", "A".repeat(248)),
        "é".repeat(251),
    ] {
        assert!(preserve_bcc32_frontend_truncated(&invalid_assertion).is_err());
    }
}

#[test]
fn zero_byte_aliases_do_not_change_back_reference_selection() {
    let signed_int_pointer = Type::Pointer {
        ty: Box::new(Type::Signedness {
            signedness: Signedness::Signed,
            ty: Box::new(primitive(PrimitiveType::Int)),
        }),
        indirection_family: IndirectionFamily::Kind11,
        equality_identity: borlandunmangler::PointerTypeEqualityIdentity::Known {
            non_emitted_qualifier_bits: 0,
        },
    };
    let plain_int_pointer = Type::Pointer {
        ty: Box::new(primitive(PrimitiveType::Int)),
        indirection_family: IndirectionFamily::Kind11,
        equality_identity: borlandunmangler::PointerTypeEqualityIdentity::Known {
            non_emitted_qualifier_bits: 0,
        },
    };
    assert_eq!(
        encode(&function(
            "signed_alias_ptrs",
            vec![signed_int_pointer, plain_int_pointer]
        ))
        .unwrap(),
        "@signed_alias_ptrs$qpit1"
    );

    let empty_qualified = Type::Qualified {
        qualifiers: CvQualifiers::default(),
        ty: Box::new(primitive(PrimitiveType::Int)),
    };
    assert!(encode(&function("empty_cv", vec![empty_qualified])).is_err());

    for (family, pointer_token, reference_token) in [
        (IndirectionFamily::Kind11, "p", "r"),
        (IndirectionFamily::Kind13, "n", "m"),
        (IndirectionFamily::Kind14, "up", "um"),
    ] {
        let pointer = Type::Pointer {
            ty: Box::new(primitive(PrimitiveType::Int)),
            indirection_family: family,
            equality_identity: borlandunmangler::PointerTypeEqualityIdentity::Known {
                non_emitted_qualifier_bits: 0,
            },
        };
        let reference = Type::Reference {
            ty: Box::new(primitive(PrimitiveType::Int)),
            indirection_family: family,
            equality_identity: borlandunmangler::PointerTypeEqualityIdentity::Known {
                non_emitted_qualifier_bits: 0,
            },
        };
        assert_eq!(
            encode(&function("pointer_family", vec![pointer])).unwrap(),
            format!("@pointer_family$q{pointer_token}i")
        );
        assert_eq!(
            encode(&function("reference_family", vec![reference])).unwrap(),
            format!("@reference_family$q{reference_token}i")
        );
    }
}

#[test]
fn numeric_slots_remain_distinct_from_empty_slots() {
    let parsed = parse("@Derived@3").unwrap();
    assert!(matches!(
        parsed,
        BorlandSymbol::Decorated(DecoratedSymbol {
            name: SymbolName::AnonymousCompilerSlot {
                index: Some(3),
                provenance: borlandunmangler::CompilerSlotProvenance::NumericOrCompilerGenerated,
            },
            ..
        })
    ));
    let numeric = BorlandSymbol::Decorated(DecoratedSymbol {
        legacy_uppercase: false,
        scope: vec![ScopeComponent::Identifier {
            name: "Derived".to_owned(),
        }],
        name_discriminator: None,
        name: SymbolName::AnonymousCompilerSlot {
            index: Some(3),
            provenance: borlandunmangler::CompilerSlotProvenance::CompilerGenerated,
        },
        entity: SymbolEntity::AnonymousCompilerSlot {
            flavor: CompilerSlotFlavor::Vsn,
        },
    });
    assert_eq!(encode(&numeric).unwrap(), "@Derived@3$vsn");
    let parsed = parse("@Derived@3$vsn").unwrap();
    assert!(matches!(
        parsed,
        BorlandSymbol::Decorated(DecoratedSymbol {
            name: SymbolName::AnonymousCompilerSlot {
                provenance: borlandunmangler::CompilerSlotProvenance::CompilerGenerated,
                ..
            },
            ..
        })
    ));
}

#[test]
fn unreachable_table_and_invalid_node_fallbacks_are_not_semantic_tokens() {
    // Cleaned BCC32 proves these only as invalid-node fallbacks or dead table
    // bytes, never members of the valid source mangling grammar.
    for invalid in ["@C@$b?$qv", "@C@$bdd$qv", "@f$q??o", "@f$qq"] {
        assert!(
            parse(invalid).is_err(),
            "accepted internal fallback {invalid}"
        );
    }
}

#[test]
fn virtual_thunk_hex_fields_are_canonical_or_explicit_compatible_signed_magnitude() {
    for invalid in [
        "@$vc1$B00$0$0$",
        "@$vc1$B0$0001$0$",
        "@$vc1$B0$abc$0$",
        "@$vc1$B0$10000$0$",
        "@$vc1$BN0$0$0$",
    ] {
        assert!(
            parse(invalid).is_err(),
            "accepted noncanonical thunk {invalid}"
        );
    }
    for valid in ["@$vc1$B0$0$0$", "@$vc1$BFFF$1$A$", "@$vc1$BNF6$51$0$"] {
        let ast = parse(valid).unwrap();
        assert_eq!(reemit_lossless(&ast).unwrap(), valid);
    }
}

#[test]
fn decimal_writer_uses_bcc32_all_or_none_cursor_guard() {
    fn boundary_symbol(final_scope_len: usize) -> BorlandSymbol {
        let mut scope = (0..32)
            .map(|_| ScopeComponent::Identifier {
                name: "A".repeat(250),
            })
            .collect::<Vec<_>>();
        scope.push(ScopeComponent::Identifier {
            name: "B".repeat(final_scope_len),
        });
        let parameter = Type::Pointer {
            ty: Box::new(Type::Array {
                dimensions: vec![Some(123)],
                ty: Box::new(primitive(PrimitiveType::Int)),
            }),
            indirection_family: IndirectionFamily::Kind11,
            equality_identity: borlandunmangler::PointerTypeEqualityIdentity::Known {
                non_emitted_qualifier_bits: 0,
            },
        };
        BorlandSymbol::Decorated(DecoratedSymbol {
            legacy_uppercase: false,
            scope,
            name_discriminator: None,
            name: SymbolName::Identifier {
                name: "emit".to_owned(),
            },
            entity: SymbolEntity::Function(signature(vec![parameter])),
        })
    }

    assert_eq!(
        encode(&boundary_symbol(140)).unwrap(),
        format!("@{}xvwc", "A".repeat(250))
    );
    assert_eq!(
        encode(&boundary_symbol(141)).unwrap(),
        format!("@{}xvxx", "A".repeat(250))
    );
}

#[test]
fn unscoped_at_identifier_preserves_byte_level_producer_ambiguity() {
    let ast = parse("@fastcall_or_cpp_data").unwrap();
    assert_eq!(
        ast,
        BorlandSymbol::UnscopedAtIdentifier {
            identifier: "fastcall_or_cpp_data".to_owned()
        }
    );
    assert_eq!(encode(&ast).unwrap(), "@fastcall_or_cpp_data");
    let json = serde_json::to_string(&ast).unwrap();
    assert_eq!(serde_json::from_str::<BorlandSymbol>(&json).unwrap(), ast);
}
