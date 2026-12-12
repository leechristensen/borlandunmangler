use borlandunmangler::{
    BorlandSymbol, CallingConvention, CvQualifiers, DecoratedSymbol, FunctionSignature,
    IndirectionFamily, PrimitiveType, SymbolEntity, SymbolName, Type, encode, parse,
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

#[test]
fn empty_parameter_lists_require_the_v_sentinel_at_every_depth() {
    for malformed in [
        "@no_args$q",
        "@only_varargs$qe",
        "@takes_no_args$qpq$i",
        "@takes_only_varargs$qpqe$i",
    ] {
        assert!(parse(malformed).is_err(), "accepted {malformed}");
    }
    for canonical in [
        "@no_args$qv",
        "@only_varargs$qve",
        "@takes_no_args$qpqv$i",
        "@takes_only_varargs$qpqve$i",
    ] {
        let ast = parse(canonical).unwrap();
        assert_eq!(encode(&ast).unwrap(), canonical);
        let json = serde_json::to_string(&ast).unwrap();
        assert_eq!(
            encode(&serde_json::from_str::<BorlandSymbol>(&json).unwrap()).unwrap(),
            canonical
        );
    }
}

#[test]
fn only_signed_char_has_an_explicit_z_token() {
    for malformed in ["@f$qzs", "@f$qzi", "@f$qzl", "@f$qzj"] {
        assert!(parse(malformed).is_err(), "accepted {malformed}");
    }
    let canonical = "@explicit_signed$qsilj";
    let ast = parse(canonical).unwrap();
    assert_eq!(encode(&ast).unwrap(), canonical);

    let signed_char = parse("@f$qzc").unwrap();
    let BorlandSymbol::Decorated(symbol) = &signed_char else {
        panic!("expected function");
    };
    let SymbolEntity::Function(signature) = &symbol.entity else {
        panic!("expected function signature");
    };
    assert!(matches!(
        signature.parameters[0],
        Type::Signedness {
            ty: ref inner,
            ..
        } if matches!(inner.as_ref(), Type::Primitive { primitive: PrimitiveType::Char })
    ));
    assert_eq!(encode(&signed_char).unwrap(), "@f$qzc");
}

#[test]
fn parameter_encoding_provenance_preserves_explicit_and_backreference_forms() {
    let ambiguous_explicit = parse("@f$qpipi").unwrap();
    let BorlandSymbol::Decorated(DecoratedSymbol {
        entity: SymbolEntity::Function(signature),
        ..
    }) = &ambiguous_explicit
    else {
        panic!("expected function");
    };
    assert!(matches!(
        signature.parameters[1],
        Type::ExplicitParameter { .. }
    ));
    assert_eq!(encode(&ambiguous_explicit).unwrap(), "@f$qpipi");

    // These two full type spellings are byte-identical, but cleaned BCC32 keeps
    // distinct cdecl/Pascal nodes and therefore does not choose t1.
    let convention_collision = "@convention_collision$qpqi$ipqi$i";
    assert_eq!(
        encode(&parse(convention_collision).unwrap()).unwrap(),
        convention_collision
    );

    let referenced = parse("@repeated_ptrs$qpit1").unwrap();
    let BorlandSymbol::Decorated(DecoratedSymbol {
        entity: SymbolEntity::Function(signature),
        ..
    }) = &referenced
    else {
        panic!("expected function");
    };
    assert!(matches!(
        signature.parameters[1],
        Type::ParameterBackReference { index: 1, .. }
    ));
    assert_eq!(encode(&referenced).unwrap(), "@repeated_ptrs$qpit1");

    let int_pointer = Type::Pointer {
        ty: Box::new(primitive(PrimitiveType::Int)),
        indirection_family: IndirectionFamily::Kind11,
        equality_identity: borlandunmangler::PointerTypeEqualityIdentity::Known {
            non_emitted_qualifier_bits: 0,
        },
    };
    assert_eq!(
        encode(&function(
            "repeated_ptrs",
            vec![int_pointer.clone(), int_pointer]
        ))
        .unwrap(),
        "@repeated_ptrs$qpit1"
    );
    assert_eq!(
        encode(&function(
            "repeat_kind14_reference",
            vec![
                Type::Reference {
                    ty: Box::new(primitive(PrimitiveType::Int)),
                    indirection_family: IndirectionFamily::Kind14,
                    equality_identity: borlandunmangler::PointerTypeEqualityIdentity::Known {
                        non_emitted_qualifier_bits: 0,
                    },
                },
                Type::Reference {
                    ty: Box::new(primitive(PrimitiveType::Int)),
                    indirection_family: IndirectionFamily::Kind14,
                    equality_identity: borlandunmangler::PointerTypeEqualityIdentity::Known {
                        non_emitted_qualifier_bits: 0,
                    },
                },
            ]
        ))
        .unwrap(),
        "@repeat_kind14_reference$qumit1"
    );

    let unknown_array = Type::Array {
        dimensions: vec![None],
        ty: Box::new(primitive(PrimitiveType::Int)),
    };
    let known_array = Type::Array {
        dimensions: vec![Some(3)],
        ty: Box::new(primitive(PrimitiveType::Int)),
    };
    assert_eq!(
        encode(&function(
            "wildcard_arrays",
            vec![unknown_array, known_array]
        ))
        .unwrap(),
        "@wildcard_arrays$qa0$it1"
    );
}
