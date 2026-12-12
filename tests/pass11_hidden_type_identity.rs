use borlandunmangler::{
    AnonymousOrEmptyCompilerKind, BorlandSymbol, CallingConvention, ClosureFlavor, ClosureIdentity,
    CvQualifiers, DecoratedSymbol, FunctionSignature, FunctionTypeEqualityIdentity,
    IndirectionFamily, NamedTypeIdentity, NamedTypeProvenance, PointerTypeEqualityIdentity,
    PrimitiveType, ScopeComponent, SymbolEntity, SymbolName, Type, encode, parse,
};

fn primitive(primitive: PrimitiveType) -> Type {
    Type::Primitive { primitive }
}

fn function(name: &str, parameters: Vec<Type>) -> BorlandSymbol {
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

fn pointer(hidden_bits: u8) -> Type {
    Type::Pointer {
        ty: Box::new(primitive(PrimitiveType::Int)),
        indirection_family: IndirectionFamily::Kind11,
        equality_identity: PointerTypeEqualityIdentity::Known {
            non_emitted_qualifier_bits: hidden_bits,
        },
    }
}

fn nested_function(hidden_bits: u16) -> Type {
    Type::Function {
        return_type: Box::new(primitive(PrimitiveType::Void)),
        parameters: vec![primitive(PrimitiveType::Int)],
        variadic: false,
        calling_convention: CallingConvention::Cdecl,
        save_registers: false,
        equality_identity: FunctionTypeEqualityIdentity::Known {
            non_emitted_comparison_bits: hidden_bits,
            prototype_mismatch_allowed: true,
        },
    }
}

fn named(type_node_key: u64) -> Type {
    Type::Named {
        name: vec![ScopeComponent::Identifier {
            name: "C".to_owned(),
        }],
        provenance: NamedTypeProvenance::Ordinary,
        identity: NamedTypeIdentity::Known {
            type_node_key,
            compiler_kind: borlandunmangler::NamedTypeCompilerKind::Named17,
            template_declaration_key: None,
        },
    }
}

#[test]
fn pointer_hidden_qualifier_bits_control_inferred_backreferences() {
    assert_eq!(
        encode(&function(
            "pointer_hidden_same",
            vec![pointer(4), pointer(4)]
        ))
        .unwrap(),
        "@pointer_hidden_same$qpit1"
    );
    assert_eq!(
        encode(&function(
            "pointer_hidden_different",
            vec![pointer(0), pointer(4)]
        ))
        .unwrap(),
        "@pointer_hidden_different$qpipi"
    );
    assert!(encode(&function("invalid_pointer_bits", vec![pointer(1)])).is_err());
}

#[test]
fn direct_and_closure_function_masks_use_their_distinct_hidden_bits() {
    // High bit 0x8000 is absent from 0x7f4d but present in 0xff4d.
    assert_eq!(
        encode(&function(
            "direct_mask",
            vec![nested_function(0), nested_function(0x8000)]
        ))
        .unwrap(),
        "@direct_mask$qqi$vt1"
    );

    let closure = |hidden_bits| Type::Closure {
        flavor: ClosureFlavor::Near,
        ty: Box::new(nested_function(hidden_bits)),
        identity: ClosureIdentity::Known {
            metadata_word: 1,
            metadata_byte: 2,
            has_ignored_leading_parameter: false,
        },
    };
    assert_eq!(
        encode(&function("closure_mask", vec![closure(0), closure(0x8000)])).unwrap(),
        "@closure_mask$qynqi$vynqi$v"
    );
}

#[test]
fn named_and_zero_token_equality_requires_known_compiler_identity() {
    assert_eq!(
        encode(&function("named_same", vec![named(7), named(7)])).unwrap(),
        "@named_same$q1Ct1"
    );
    assert_eq!(
        encode(&function("named_different", vec![named(7), named(8)])).unwrap(),
        "@named_different$q1C1C"
    );

    let known_zero = |compiler_kind, producer_key| Type::KnownAnonymousOrEmpty {
        compiler_kind,
        producer_key,
    };
    assert_eq!(
        encode(&function(
            "zero_same",
            vec![
                known_zero(AnonymousOrEmptyCompilerKind::Named17, 1),
                known_zero(AnonymousOrEmptyCompilerKind::Named17, 1),
            ]
        ))
        .unwrap(),
        "@zero_same$q0t1"
    );
    assert_eq!(
        encode(&function(
            "zero_cross_kind",
            vec![
                known_zero(AnonymousOrEmptyCompilerKind::Named17, 1),
                known_zero(AnonymousOrEmptyCompilerKind::NullRelated18, 1),
            ]
        ))
        .unwrap(),
        "@zero_cross_kind$q00"
    );

    for mangled in ["@parsed_named$q1C1C", "@parsed_zero$q00"] {
        assert_eq!(encode(&parse(mangled).unwrap()).unwrap(), mangled);
    }
}

#[test]
fn internal_identity_kind_is_structured_but_explicitly_unencodable() {
    let internal = Type::InternalIdentityValue {
        identity_value: 0x1234,
        comparison_enabled: true,
        producer_key: None,
    };
    assert!(encode(&function("internal", vec![internal])).is_err());
}
