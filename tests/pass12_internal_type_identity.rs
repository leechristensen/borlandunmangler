use borlandunmangler::{
    BorlandSymbol, CallingConvention, ClosureFlavor, ClosureIdentity, CvQualifiers,
    DecoratedSymbol, FunctionSignature, FunctionTypeEqualityIdentity, MemberPointerIdentity,
    NamedTypeCompilerKind, NamedTypeIdentity, NamedTypeProvenance, PrimitiveType, ScopeComponent,
    SymbolEntity, SymbolName, Type, encode, parse,
};

fn primitive(primitive: PrimitiveType) -> Type {
    Type::Primitive { primitive }
}

fn outer(name: &str, parameters: Vec<Type>) -> BorlandSymbol {
    BorlandSymbol::Decorated(DecoratedSymbol {
        legacy_uppercase: false,
        scope: Vec::new(),
        name_discriminator: None,
        name: SymbolName::Identifier {
            name: name.to_owned(),
        },
        entity: SymbolEntity::Function(FunctionSignature {
            parameters,
            variadic: false,
            calling_convention: CallingConvention::Cdecl,
            qualifiers: CvQualifiers::default(),
            save_registers: false,
        }),
    })
}

fn nested_function(
    parameter: PrimitiveType,
    hidden_bits: u16,
    prototype_mismatch_allowed: bool,
) -> Type {
    Type::Function {
        return_type: Box::new(primitive(PrimitiveType::Void)),
        parameters: vec![primitive(parameter)],
        variadic: false,
        calling_convention: CallingConvention::Cdecl,
        save_registers: false,
        equality_identity: FunctionTypeEqualityIdentity::Known {
            non_emitted_comparison_bits: hidden_bits,
            prototype_mismatch_allowed,
        },
    }
}

fn closure(ty: Type, ignored: bool) -> Type {
    Type::Closure {
        flavor: ClosureFlavor::Near,
        ty: Box::new(ty),
        identity: ClosureIdentity::Known {
            metadata_word: 1,
            metadata_byte: 2,
            has_ignored_leading_parameter: ignored,
        },
    }
}

fn named(compiler_kind: NamedTypeCompilerKind, key: u64) -> Type {
    Type::Named {
        name: vec![ScopeComponent::Identifier {
            name: "C".to_owned(),
        }],
        provenance: NamedTypeProvenance::Ordinary,
        identity: NamedTypeIdentity::Known {
            type_node_key: key,
            compiler_kind,
            template_declaration_key: None,
        },
    }
}

#[test]
fn direct_function_prototype_state_follows_all_three_compiler_paths() {
    assert_eq!(
        encode(&outer(
            "prototype_clear",
            vec![
                nested_function(PrimitiveType::Int, 0, true),
                nested_function(PrimitiveType::Long, 0, true),
            ],
        ))
        .unwrap(),
        "@prototype_clear$qqi$vql$v"
    );

    assert_eq!(
        encode(&outer(
            "prototype_both_set",
            vec![
                nested_function(PrimitiveType::Int, 8, false),
                nested_function(PrimitiveType::Long, 8, false),
            ],
        ))
        .unwrap(),
        "@prototype_both_set$qqi$vt1"
    );

    for (name, first, second) in [
        (
            "prototype_mismatch_forward",
            nested_function(PrimitiveType::Int, 0, true),
            nested_function(PrimitiveType::Long, 8, false),
        ),
        (
            "prototype_mismatch_reverse",
            nested_function(PrimitiveType::Int, 8, false),
            nested_function(PrimitiveType::Long, 0, true),
        ),
    ] {
        assert!(
            encode(&outer(name, vec![first, second]))
                .unwrap()
                .ends_with("t1")
        );
    }

    assert_eq!(
        encode(&outer(
            "prototype_mismatch_rejected",
            vec![
                nested_function(PrimitiveType::Int, 0, false),
                nested_function(PrimitiveType::Long, 8, false),
            ],
        ))
        .unwrap(),
        "@prototype_mismatch_rejected$qqi$vql$v"
    );
}

#[test]
fn closure_shape_keeps_exact_prototype_mask_and_skips_metadata_provenance() {
    assert_eq!(
        encode(&outer(
            "closure_prototype_mask",
            vec![
                closure(nested_function(PrimitiveType::Int, 0, true), false),
                closure(nested_function(PrimitiveType::Int, 8, true), false),
            ],
        ))
        .unwrap(),
        "@closure_prototype_mask$qynqi$vynqi$v"
    );

    assert_eq!(
        encode(&outer(
            "closure_ignored_metadata",
            vec![
                closure(nested_function(PrimitiveType::Int, 0, true), true),
                closure(nested_function(PrimitiveType::Int, 0, true), false),
            ],
        ))
        .unwrap(),
        "@closure_ignored_metadata$qynqi$vt1"
    );
}

#[test]
fn member_pointer_full_qualifier_identity_is_compared_and_validated() {
    let member = |qualifier_bits| Type::MemberPointer {
        class: vec![ScopeComponent::Identifier {
            name: "Owner".to_owned(),
        }],
        ty: Box::new(primitive(PrimitiveType::Int)),
        identity: MemberPointerIdentity::Known {
            producer_key: 1,
            qualifier_bits,
        },
    };
    assert_eq!(
        encode(&outer("member_hidden_same", vec![member(4), member(4)])).unwrap(),
        "@member_hidden_same$qM5Ownerit1"
    );
    assert_eq!(
        encode(&outer(
            "member_hidden_different",
            vec![member(0), member(4)],
        ))
        .unwrap(),
        "@member_hidden_different$qM5OwneriM5Owneri"
    );
    assert!(encode(&outer("member_invalid_cv", vec![member(1)])).is_err());

    let valid_const = Type::MemberPointer {
        class: vec![ScopeComponent::Identifier {
            name: "Owner".to_owned(),
        }],
        ty: Box::new(Type::Qualified {
            qualifiers: CvQualifiers {
                is_const: true,
                is_volatile: false,
            },
            ty: Box::new(primitive(PrimitiveType::Int)),
        }),
        identity: MemberPointerIdentity::Known {
            producer_key: 1,
            qualifier_bits: 1,
        },
    };
    assert_eq!(
        encode(&outer("member_valid_cv", vec![valid_const])).unwrap(),
        "@member_valid_cv$qM5Ownerxi"
    );
}

#[test]
fn named_kind17_and_related_kind18_never_collapse() {
    assert_eq!(
        encode(&outer(
            "related_same_node",
            vec![
                named(NamedTypeCompilerKind::Related18, 7),
                named(NamedTypeCompilerKind::Related18, 7),
            ],
        ))
        .unwrap(),
        "@related_same_node$q1Ct1"
    );
    assert_eq!(
        encode(&outer(
            "related_distinct_node",
            vec![
                named(NamedTypeCompilerKind::Related18, 7),
                named(NamedTypeCompilerKind::Related18, 8),
            ],
        ))
        .unwrap(),
        "@related_distinct_node$q1C1C"
    );
    assert_eq!(
        encode(&outer(
            "named_cross_kind",
            vec![
                named(NamedTypeCompilerKind::Named17, 7),
                named(NamedTypeCompilerKind::Related18, 7),
            ],
        ))
        .unwrap(),
        "@named_cross_kind$q1C1C"
    );

    let parsed = parse("@parsed_named_cross$q1C1C").unwrap();
    assert_eq!(encode(&parsed).unwrap(), "@parsed_named_cross$q1C1C");
}

#[test]
fn schema14_identities_round_trip_json_without_emitting_identity_bytes() {
    let symbol = outer(
        "json_identity",
        vec![
            nested_function(PrimitiveType::Int, 8, true),
            named(NamedTypeCompilerKind::Related18, 42),
        ],
    );
    let encoded = encode(&symbol).unwrap();
    let json = serde_json::to_string(&symbol).unwrap();
    let decoded: BorlandSymbol = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, symbol);
    assert_eq!(encode(&decoded).unwrap(), encoded);
}
