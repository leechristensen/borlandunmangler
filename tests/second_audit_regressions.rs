use borlandunmangler::{
    BorlandSymbol, CallingConvention, CvQualifiers, DecoratedSymbol, FunctionSignature,
    IndirectionFamily, PrimitiveType, ScopeComponent, Signedness, SymbolEntity, SymbolName,
    TemplateArgument, Type, encode, parse,
};

fn primitive(primitive: PrimitiveType) -> Type {
    Type::Primitive { primitive }
}
fn identifier(name: &str) -> ScopeComponent {
    ScopeComponent::Identifier {
        name: name.to_owned(),
    }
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
fn function(name: &str, signature: FunctionSignature) -> BorlandSymbol {
    BorlandSymbol::Decorated(DecoratedSymbol {
        legacy_uppercase: false,
        scope: Vec::new(),
        name_discriminator: None,
        name: SymbolName::Identifier {
            name: name.to_owned(),
        },
        entity: SymbolEntity::Function(signature),
    })
}

#[test]
fn compiler_proved_variadic_and_local_operator_names_round_trip_semantically() {
    for mangled in [
        "@only_varargs$qve",
        "@takes_only_varargs$qpqve$i",
        "@$xt$0@Callable@$bfnc$qv@Local@",
        "@0@Callable@$bfnc$qv@Local@$bdtr$qv",
        "@0@Callable@$bfnc$qv@Local@3",
        "@0@Callable@$bfnc$qv@Local@method$qv",
    ] {
        let ast = parse(mangled).unwrap_or_else(|error| panic!("{mangled}: {error}"));
        assert_eq!(encode(&ast).unwrap(), mangled);
        let json = serde_json::to_string(&ast).unwrap();
        let decoded: BorlandSymbol = serde_json::from_str(&json).unwrap();
        assert_eq!(encode(&decoded).unwrap(), mangled);
    }
}

#[test]
fn uppercase_data_is_not_misclassified_as_legacy_pascal() {
    for mangled in ["@NS@FOO", "@NS@TYPE@DATA", "@NS@BAR$qv"] {
        let ast = parse(mangled).unwrap();
        let BorlandSymbol::Decorated(symbol) = &ast else {
            unreachable!()
        };
        assert!(!symbol.legacy_uppercase);
        assert_eq!(encode(&ast).unwrap(), mangled);
    }
    let ast = parse("@CC_PASCAL$QI").unwrap();
    let BorlandSymbol::Decorated(symbol) = &ast else {
        unreachable!()
    };
    assert!(symbol.legacy_uppercase);
    assert_eq!(encode(&ast).unwrap(), "@CC_PASCAL$QI");
}

#[test]
fn pascal_is_implicit_normally_and_forced_only_by_typed_descriptors() {
    let nested = Type::Function {
        return_type: Box::new(primitive(PrimitiveType::Int)),
        parameters: vec![primitive(PrimitiveType::Int)],
        variadic: false,
        calling_convention: CallingConvention::Pascal,
        save_registers: false,
        equality_identity: borlandunmangler::FunctionTypeEqualityIdentity::Known {
            non_emitted_comparison_bits: 0,
            prototype_mismatch_allowed: true,
        },
    };
    let pointer = Type::Pointer {
        ty: Box::new(nested.clone()),
        indirection_family: IndirectionFamily::Kind11,
        equality_identity: borlandunmangler::PointerTypeEqualityIdentity::Known {
            non_emitted_qualifier_bits: 0,
        },
    };
    assert_eq!(
        encode(&function("f", signature(vec![pointer]))).unwrap(),
        "@f$qpqi$i"
    );
    let descriptor = BorlandSymbol::Decorated(DecoratedSymbol {
        legacy_uppercase: false,
        scope: Vec::new(),
        name_discriminator: None,
        name: SymbolName::TypedDescriptor,
        entity: SymbolEntity::TypedDescriptor {
            described_type: nested,
            qualifiers: CvQualifiers::default(),
            flavor: borlandunmangler::DescriptorFlavor::Type,
        },
    });
    assert_eq!(encode(&descriptor).unwrap(), "@$xt$qqpi$i");
}

#[test]
fn semantic_encoder_rejects_non_bcc32_type_combinations() {
    let invalid_types = [
        primitive(PrimitiveType::Ellipsis),
        Type::Array {
            dimensions: Vec::new(),
            ty: Box::new(primitive(PrimitiveType::Int)),
        },
        Type::Array {
            dimensions: vec![Some(0)],
            ty: Box::new(primitive(PrimitiveType::Int)),
        },
        Type::Array {
            dimensions: vec![Some(u64::from(u32::MAX) + 1)],
            ty: Box::new(primitive(PrimitiveType::Int)),
        },
        Type::Signedness {
            signedness: Signedness::Unsigned,
            ty: Box::new(primitive(PrimitiveType::Double)),
        },
    ];
    for ty in invalid_types {
        assert!(encode(&function("f", signature(vec![ty]))).is_err());
    }
    assert!(
        encode(&function(
            "f",
            signature(vec![primitive(PrimitiveType::Void)])
        ))
        .is_err()
    );
}

#[test]
fn signedness_is_limited_to_the_recovered_primitive_table() {
    for (signedness, primitive_type, expected) in [
        (Signedness::Signed, PrimitiveType::Char, "zc"),
        (Signedness::Signed, PrimitiveType::Int, "i"),
        (Signedness::Unsigned, PrimitiveType::Char, "uc"),
        (Signedness::Unsigned, PrimitiveType::Short, "us"),
        (Signedness::Unsigned, PrimitiveType::Int, "ui"),
        (Signedness::Unsigned, PrimitiveType::Long, "ul"),
        (Signedness::Unsigned, PrimitiveType::Int64, "uj"),
    ] {
        let ty = Type::Signedness {
            signedness,
            ty: Box::new(primitive(primitive_type)),
        };
        assert_eq!(
            encode(&function("f", signature(vec![ty]))).unwrap(),
            format!("@f$q{expected}")
        );
    }
}

fn integral(value: &str, ty: Type) -> BorlandSymbol {
    BorlandSymbol::Decorated(DecoratedSymbol {
        legacy_uppercase: false,
        scope: vec![ScopeComponent::Template {
            name: "Value".to_owned(),
            arguments: vec![TemplateArgument::Integral {
                ty,
                value: value.to_owned(),
            }],
        }],
        name_discriminator: None,
        name: SymbolName::Identifier {
            name: "object".to_owned(),
        },
        entity: SymbolEntity::Data,
    })
}

#[test]
fn integral_and_identifier_domains_are_validated() {
    for value in ["-2147483648", "0", "2147483647"] {
        assert!(encode(&integral(value, primitive(PrimitiveType::Int))).is_ok());
    }
    let unsigned = || Type::Signedness {
        signedness: Signedness::Unsigned,
        ty: Box::new(primitive(PrimitiveType::Int)),
    };
    assert!(encode(&integral("-1", unsigned())).is_ok());
    for value in ["", "+1", "01", "2147483648", "-2147483649", "word"] {
        assert!(
            encode(&integral(value, primitive(PrimitiveType::Int))).is_err(),
            "{value}"
        );
    }
    for value in ["4294967295", "4294967296"] {
        assert!(encode(&integral(value, unsigned())).is_err(), "{value}");
    }
    for bad in ["", "1bad", "bad$name", "bad@name", "bad%name", "caf\u{e9}"] {
        assert!(
            encode(&function(bad, signature(Vec::new()))).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn address_arguments_support_structured_identifier_emitter_forms() {
    let symbol = BorlandSymbol::Decorated(DecoratedSymbol {
        legacy_uppercase: false,
        scope: vec![ScopeComponent::Template {
            name: "Address".to_owned(),
            arguments: vec![TemplateArgument::MemberAddress {
                ty: Type::MemberPointer {
                    class: vec![identifier("Owner")],
                    ty: Box::new(primitive(PrimitiveType::Int)),
                    identity: borlandunmangler::MemberPointerIdentity::UnknownFromMangledBytes,
                },
                owner: Box::new(identifier("Owner")),
                member: Box::new(identifier("member")),
                identity: borlandunmangler::MemberAddressIdentity::UnknownFromMangledBytes,
            }],
        }],
        name_discriminator: None,
        name: SymbolName::Identifier {
            name: "object".to_owned(),
        },
        entity: SymbolEntity::Data,
    });
    assert_eq!(
        encode(&symbol).unwrap(),
        "@%Address$mM5Owneri$Owner$member%@object"
    );
    let BorlandSymbol::Decorated(mut templated) = symbol else {
        unreachable!()
    };
    let ScopeComponent::Template { arguments, .. } = &mut templated.scope[0] else {
        unreachable!()
    };
    let TemplateArgument::MemberAddress { owner, .. } = &mut arguments[0] else {
        unreachable!()
    };
    *owner = Box::new(ScopeComponent::Template {
        name: "Owner".to_owned(),
        arguments: Vec::new(),
    });
    let encoded = encode(&BorlandSymbol::Decorated(templated)).unwrap();
    assert_eq!(encoded, "@%Address$mM5Owneri$%Owner%$member%@object");
    assert_eq!(encode(&parse(&encoded).unwrap()).unwrap(), encoded);
}
