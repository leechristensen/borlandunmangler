use borlandunmangler::{
    BorlandSymbol, CallingConvention, ClosureFlavor, CvQualifiers, DecoratedSymbol,
    FunctionSignature, IndirectionFamily, Operator, PrimitiveType, ScopeComponent, SymbolEntity,
    SymbolName, TemplateArgument, Type, WideIntegralValue, encode, reemit_lossless, render,
    shorten_bcc32,
};

#[test]
fn rejects_removed_original_encoding_field() {
    let json = r#"{
        "legacy_uppercase": false,
        "scope": [],
        "name": {"kind": "identifier", "name": "f"},
        "entity": {"kind": "data"},
        "original_encoding": "@f"
    }"#;
    let error = serde_json::from_str::<borlandunmangler::DecoratedSymbol>(json)
        .expect_err("original_encoding must not be accepted into the semantic AST");
    assert!(
        error
            .to_string()
            .contains("unknown field `original_encoding`")
    );
}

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

fn decorated(scope: Vec<ScopeComponent>, name: SymbolName, entity: SymbolEntity) -> BorlandSymbol {
    BorlandSymbol::Decorated(DecoratedSymbol {
        legacy_uppercase: false,
        scope,
        name_discriminator: None,
        name,
        entity,
    })
}

#[test]
fn constructs_scoped_qualified_stdcall_function_without_parsing() {
    let mut function = signature(vec![
        primitive(PrimitiveType::Int),
        Type::Signedness {
            signedness: borlandunmangler::Signedness::Unsigned,
            ty: Box::new(primitive(PrimitiveType::Int)),
        },
    ]);
    function.calling_convention = CallingConvention::Stdcall;
    function.qualifiers.is_const = true;
    let symbol = decorated(
        vec![identifier("Ns"), identifier("C")],
        SymbolName::Identifier {
            name: "f".to_owned(),
        },
        SymbolEntity::Function(function),
    );
    assert_eq!(encode(&symbol).unwrap(), "@Ns@C@f$xqqsiui");
}

#[test]
fn constructs_template_arguments_without_parsing() {
    let template = ScopeComponent::Template {
        name: "Box".to_owned(),
        arguments: vec![
            TemplateArgument::Type {
                ty: primitive(PrimitiveType::Int),
            },
            TemplateArgument::Integral {
                ty: primitive(PrimitiveType::Int),
                value: "7".to_owned(),
            },
            TemplateArgument::WideIntegral {
                ty: primitive(PrimitiveType::Int64),
                value: WideIntegralValue::ProducerKnownRaw { raw_value: 0 },
            },
            TemplateArgument::GlobalAddress {
                ty: Type::Pointer {
                    ty: Box::new(primitive(PrimitiveType::Int)),
                    indirection_family: IndirectionFamily::Kind11,
                    equality_identity: borlandunmangler::PointerTypeEqualityIdentity::Known {
                        non_emitted_qualifier_bits: 0,
                    },
                },
                name: Box::new(identifier("global")),
                identity: borlandunmangler::GlobalAddressIdentity::Known {
                    qualified_target: vec![identifier("global")],
                    payload_discriminator: 0,
                },
            },
            TemplateArgument::MemberAddress {
                ty: Type::MemberPointer {
                    class: vec![identifier("C")],
                    ty: Box::new(primitive(PrimitiveType::Int)),
                    identity: borlandunmangler::MemberPointerIdentity::UnknownFromMangledBytes,
                },
                owner: Box::new(identifier("C")),
                member: Box::new(identifier("member")),
                identity: borlandunmangler::MemberAddressIdentity::Known {
                    qualified_member: vec![identifier("C"), identifier("member")],
                },
            },
        ],
    };
    let symbol = decorated(
        vec![template],
        SymbolName::Identifier {
            name: "value".to_owned(),
        },
        SymbolEntity::Data,
    );
    assert_eq!(
        encode(&symbol).unwrap(),
        "@%Box$ti$ii$7$jj$$gpi$global$mM1Ci$C$member%@value"
    );
}

#[test]
fn wide_integral_template_argument_encodes_recovered_u64_domain() {
    for (raw_value, expected) in [
        (0, "@%I64Arg$jj$%@value"),
        (7, "@%I64Arg$jj$7%@value"),
        (4_294_967_297, "@%I64Arg$jj$4294967297%@value"),
        (u64::MAX, "@%I64Arg$jj$18446744073709551615%@value"),
    ] {
        let symbol = decorated(
            vec![ScopeComponent::Template {
                name: "I64Arg".to_owned(),
                arguments: vec![TemplateArgument::WideIntegral {
                    ty: primitive(PrimitiveType::Int64),
                    value: WideIntegralValue::ProducerKnownRaw { raw_value },
                }],
            }],
            SymbolName::Identifier {
                name: "value".to_owned(),
            },
            SymbolEntity::Data,
        );
        assert_eq!(encode(&symbol).unwrap(), expected);
        let reparsed = borlandunmangler::parse(expected).unwrap();
        assert_eq!(encode(&reparsed).unwrap(), expected);
    }
}

#[test]
fn wide_integral_producer_state_models_destructive_trailing_zero_loss() {
    for (raw_value, digits) in [
        (1, "1"),
        (10, "1"),
        (100, "1"),
        (120, "12"),
        (1_010, "101"),
        (10_000_000_000_000_000_000, "1"),
    ] {
        let symbol = decorated(
            vec![ScopeComponent::Template {
                name: "I64Arg".to_owned(),
                arguments: vec![TemplateArgument::WideIntegral {
                    ty: primitive(PrimitiveType::Int64),
                    value: WideIntegralValue::ProducerKnownRaw { raw_value },
                }],
            }],
            SymbolName::Identifier {
                name: "value".to_owned(),
            },
            SymbolEntity::Data,
        );
        let expected = format!("@%I64Arg$jj${digits}%@value");
        assert_eq!(encode(&symbol).unwrap(), expected);

        let json = serde_json::to_string(&symbol).unwrap();
        let decoded: BorlandSymbol = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, symbol);
        assert_eq!(encode(&decoded).unwrap(), expected);

        let parsed = borlandunmangler::parse(&expected).unwrap();
        assert_ne!(parsed, symbol, "raw producer value must not be inferred");
        assert_eq!(encode(&parsed).unwrap(), expected);
        let parsed_json = serde_json::to_string(&parsed).unwrap();
        let reparsed: BorlandSymbol = serde_json::from_str(&parsed_json).unwrap();
        assert_eq!(reparsed, parsed);
        assert_eq!(encode(&reparsed).unwrap(), expected);
    }

    assert!(borlandunmangler::parse("@%I64Arg$jj$10%@value").is_err());
}

#[test]
fn empty_wide_integral_parsing_recovers_exact_zero_identity() {
    let mangled = "@%I64Arg$jj$%@value";
    let parsed = borlandunmangler::parse(mangled).unwrap();
    let BorlandSymbol::Decorated(DecoratedSymbol { scope, .. }) = &parsed else {
        panic!("expected decorated symbol");
    };
    let [ScopeComponent::Template { arguments, .. }] = scope.as_slice() else {
        panic!("expected template scope");
    };
    let [TemplateArgument::WideIntegral { value, .. }] = arguments.as_slice() else {
        panic!("expected wide-integral argument");
    };
    assert_eq!(value, &WideIntegralValue::ProducerKnownRaw { raw_value: 0 });
    assert_eq!(render(&parsed), "I64Arg<0>::value");
    assert_eq!(encode(&parsed).unwrap(), mangled);

    let json = serde_json::to_string(&parsed).unwrap();
    assert!(json.contains(r#""kind":"producer_known_raw","raw_value":0"#));
    let decoded: BorlandSymbol = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, parsed);
    assert_eq!(encode(&decoded).unwrap(), mangled);
}

fn wide_named(type_node_key: u64, value: WideIntegralValue) -> Type {
    Type::Named {
        name: vec![ScopeComponent::Template {
            name: "Wide".to_owned(),
            arguments: vec![TemplateArgument::WideIntegral {
                ty: primitive(PrimitiveType::Int64),
                value,
            }],
        }],
        provenance: borlandunmangler::NamedTypeProvenance::Ordinary,
        identity: borlandunmangler::NamedTypeIdentity::Known {
            type_node_key,
            compiler_kind: borlandunmangler::NamedTypeCompilerKind::Named17,
            template_declaration_key: Some(0x20),
        },
    }
}

#[test]
fn recovered_zero_participates_in_backrefs_but_nonzero_digits_remain_ambiguous() {
    let zero_lhs = wide_named(1, WideIntegralValue::ProducerKnownRaw { raw_value: 0 });
    let zero_rhs = wide_named(2, WideIntegralValue::ProducerKnownRaw { raw_value: 0 });
    let zero_function = decorated(
        Vec::new(),
        SymbolName::Identifier {
            name: "zero_repeat".to_owned(),
        },
        SymbolEntity::Function(signature(vec![zero_lhs, zero_rhs])),
    );
    assert_eq!(
        encode(&zero_function).unwrap(),
        "@zero_repeat$q10%Wide$jj$%t1"
    );

    let unknown_lhs = wide_named(
        1,
        WideIntegralValue::EmittedUnknownRaw {
            digits: "1".to_owned(),
        },
    );
    let unknown_rhs = wide_named(
        2,
        WideIntegralValue::EmittedUnknownRaw {
            digits: "1".to_owned(),
        },
    );
    let unknown_function = decorated(
        Vec::new(),
        SymbolName::Identifier {
            name: "unknown_repeat".to_owned(),
        },
        SymbolEntity::Function(signature(vec![unknown_lhs, unknown_rhs])),
    );
    assert_eq!(
        encode(&unknown_function).unwrap(),
        "@unknown_repeat$q11%Wide$jj$1%11%Wide$jj$1%"
    );

    let impossible_unknown_zero = wide_named(
        1,
        WideIntegralValue::EmittedUnknownRaw {
            digits: String::new(),
        },
    );
    let invalid = decorated(
        Vec::new(),
        SymbolName::Identifier {
            name: "invalid".to_owned(),
        },
        SymbolEntity::Function(signature(vec![impossible_unknown_zero])),
    );
    assert!(encode(&invalid).is_err());
}

#[test]
fn shortened_names_do_not_infer_hidden_wide_integral_identity() {
    let mut retained = "@%I64Arg$jj$%".to_owned();
    retained.push_str(&"A".repeat(251 - retained.len()));
    let parsed = borlandunmangler::parse(&format!("{retained}zzzz")).unwrap();
    assert!(matches!(parsed, BorlandSymbol::CompilerShortened { .. }));
}

#[test]
fn wide_integral_template_argument_rejects_noncanonical_or_signed_values() {
    for digits in ["0", "007", "-1", "+1", "10", "18446744073709551616"] {
        let symbol = decorated(
            vec![ScopeComponent::Template {
                name: "I64Arg".to_owned(),
                arguments: vec![TemplateArgument::WideIntegral {
                    ty: primitive(PrimitiveType::Int64),
                    value: WideIntegralValue::EmittedUnknownRaw {
                        digits: digits.to_owned(),
                    },
                }],
            }],
            SymbolName::Identifier {
                name: "value".to_owned(),
            },
            SymbolEntity::Data,
        );
        assert!(encode(&symbol).is_err(), "unexpectedly accepted {digits}");
    }
}

#[test]
fn constructs_indirection_families_operator_and_discriminator_without_parsing() {
    let pointer = Type::Pointer {
        ty: Box::new(primitive(PrimitiveType::Void)),
        indirection_family: IndirectionFamily::Kind13,
        equality_identity: borlandunmangler::PointerTypeEqualityIdentity::Known {
            non_emitted_qualifier_bits: 0,
        },
    };
    let mut function = signature(vec![pointer]);
    function.variadic = true;
    let symbol = BorlandSymbol::Decorated(DecoratedSymbol {
        legacy_uppercase: false,
        scope: vec![identifier("C")],
        name_discriminator: Some("0".to_owned()),
        name: SymbolName::Operator {
            operator: Operator::Call,
        },
        entity: SymbolEntity::Function(function),
    });
    assert_eq!(encode(&symbol).unwrap(), "@C@0$bcall$qnve");
}

#[test]
fn constructs_typed_descriptor_and_legacy_uppercase_without_parsing() {
    let descriptor = decorated(
        Vec::new(),
        SymbolName::TypedDescriptor,
        SymbolEntity::TypedDescriptor {
            described_type: primitive(PrimitiveType::Int),
            qualifiers: CvQualifiers {
                is_const: true,
                is_volatile: false,
            },
            flavor: borlandunmangler::DescriptorFlavor::Type,
        },
    );
    assert_eq!(encode(&descriptor).unwrap(), "@$xt$xi");

    let published_descriptor = decorated(
        Vec::new(),
        SymbolName::TypedDescriptor,
        SymbolEntity::TypedDescriptor {
            described_type: primitive(PrimitiveType::Int),
            qualifiers: CvQualifiers::default(),
            flavor: borlandunmangler::DescriptorFlavor::Published,
        },
    );
    assert_eq!(encode(&published_descriptor).unwrap(), "@$xp$i");

    let BorlandSymbol::Decorated(mut legacy) = decorated(
        Vec::new(),
        SymbolName::Identifier {
            name: "cc_pascal".to_owned(),
        },
        SymbolEntity::Function(signature(vec![primitive(PrimitiveType::Int)])),
    ) else {
        unreachable!()
    };
    legacy.legacy_uppercase = true;
    assert_eq!(
        encode(&BorlandSymbol::Decorated(legacy)).unwrap(),
        "@CC_PASCAL$QI"
    );
}

#[test]
fn constructs_oversized_spelling_and_reproduces_compiler_digest() {
    let full = format!("@{}$qi", "A".repeat(250));
    assert_eq!(
        shorten_bcc32(&full, 255).unwrap(),
        format!("@{}zzvx", "A".repeat(250))
    );

    let oversized_ast = decorated(
        Vec::new(),
        SymbolName::Identifier {
            name: "A".repeat(250),
        },
        SymbolEntity::Function(signature(vec![primitive(PrimitiveType::Int)])),
    );
    assert_eq!(
        encode(&oversized_ast).unwrap(),
        format!("@{}zzvx", "A".repeat(250))
    );
}

#[test]
fn reproduces_bcc32_internal_mangling_buffer_saturation() {
    let long_component = "A".repeat(250);
    let long_type = Type::Named {
        name: (0..40).map(|_| identifier(&long_component)).collect(),
        provenance: borlandunmangler::NamedTypeProvenance::Ordinary,
        identity: borlandunmangler::NamedTypeIdentity::Known {
            type_node_key: 0,
            compiler_kind: borlandunmangler::NamedTypeCompilerKind::Named17,
            template_declaration_key: None,
        },
    };
    let symbol = decorated(
        Vec::new(),
        SymbolName::Identifier {
            name: "buffer_overflow".to_owned(),
        },
        SymbolEntity::Function(signature(vec![long_type])),
    );
    let encoded = encode(&symbol).unwrap();
    assert_eq!(encoded.len(), 255);
    assert!(encoded.starts_with("@buffer_overflow$q8168"));
    assert!(encoded.ends_with("xvz7"));
}

#[test]
fn lossless_reemission_is_explicit_and_does_not_make_shortening_semantic() {
    let undecorated = BorlandSymbol::Undecorated {
        text: "_c_symbol".to_owned(),
    };
    assert_eq!(encode(&undecorated).unwrap(), "_c_symbol");
    assert_eq!(reemit_lossless(&undecorated).unwrap(), "_c_symbol");

    let shortened = BorlandSymbol::CompilerShortened {
        retained_prefix: "@prefix".to_owned(),
        digest: "zzvx".to_owned(),
        provenance: borlandunmangler::ShortenedNameProvenance::DigestShape,
    };
    assert!(encode(&shortened).is_err());
    assert_eq!(reemit_lossless(&shortened).unwrap(), "@prefixzzvx");

    let json = serde_json::to_string(&shortened).unwrap();
    let decoded: BorlandSymbol = serde_json::from_str(&json).unwrap();
    assert!(encode(&decoded).is_err());
    assert_eq!(reemit_lossless(&decoded).unwrap(), "@prefixzzvx");
}

#[test]
fn constructs_template_static_helper_and_local_scope_without_parsing() {
    let helper = decorated(
        vec![ScopeComponent::Template {
            name: "StaticTemplate".to_owned(),
            arguments: vec![TemplateArgument::Type {
                ty: primitive(PrimitiveType::Int),
            }],
        }],
        SymbolName::Identifier {
            name: "object".to_owned(),
        },
        SymbolEntity::TemplateStaticDataHelper {
            flavor: borlandunmangler::StaticDataHelperFlavor::Cf,
            wrapped: Box::new(SymbolEntity::Data),
        },
    );
    assert_eq!(
        encode(&helper).unwrap(),
        "@@$cf$@%StaticTemplate$ti%@object"
    );

    let local_scope = ScopeComponent::LocalScope {
        discriminator: "2".to_owned(),
        function_scope: Vec::new(),
        function_name: SymbolName::Identifier {
            name: "local_collisions".to_owned(),
        },
        function_signature: signature(vec![primitive(PrimitiveType::Int)]),
        class_name: "Local".to_owned(),
    };
    let local_method = decorated(
        vec![local_scope],
        SymbolName::Identifier {
            name: "method".to_owned(),
        },
        SymbolEntity::Function(signature(Vec::new())),
    );
    assert_eq!(
        encode(&local_method).unwrap(),
        "@2@local_collisions$qi@Local@method$qv"
    );
}

#[test]
fn constructs_every_primitive_calling_convention_and_cv_branch() {
    for (primitive_type, token) in [
        (PrimitiveType::Char, "c"),
        (PrimitiveType::Wchar, "b"),
        (PrimitiveType::Short, "s"),
        (PrimitiveType::Int, "i"),
        (PrimitiveType::Long, "l"),
        (PrimitiveType::Float, "f"),
        (PrimitiveType::Double, "d"),
        (PrimitiveType::LongDouble, "g"),
        (PrimitiveType::Int64, "j"),
    ] {
        let symbol = decorated(
            Vec::new(),
            SymbolName::Identifier {
                name: "f".to_owned(),
            },
            SymbolEntity::Function(signature(vec![primitive(primitive_type)])),
        );
        assert_eq!(encode(&symbol).unwrap(), format!("@f$q{token}"));
    }
    let no_parameters = decorated(
        Vec::new(),
        SymbolName::Identifier {
            name: "f".to_owned(),
        },
        SymbolEntity::Function(signature(Vec::new())),
    );
    assert_eq!(encode(&no_parameters).unwrap(), "@f$qv");
    let explicit_void = decorated(
        Vec::new(),
        SymbolName::Identifier {
            name: "f".to_owned(),
        },
        SymbolEntity::Function(signature(vec![primitive(PrimitiveType::Void)])),
    );
    assert!(encode(&explicit_void).is_err());
    for invalid in [PrimitiveType::Signed, PrimitiveType::Unsigned] {
        let symbol = decorated(
            Vec::new(),
            SymbolName::Identifier {
                name: "f".to_owned(),
            },
            SymbolEntity::Function(signature(vec![primitive(invalid)])),
        );
        assert!(encode(&symbol).is_err());
    }
    let ellipsis = decorated(
        Vec::new(),
        SymbolName::Identifier {
            name: "f".to_owned(),
        },
        SymbolEntity::Function(signature(vec![primitive(PrimitiveType::Ellipsis)])),
    );
    assert!(encode(&ellipsis).is_err());

    for (convention, token) in [
        (CallingConvention::Cdecl, ""),
        (CallingConvention::Pascal, ""),
        (CallingConvention::Fastcall, "qr"),
        (CallingConvention::Fortran, "qf"),
        (CallingConvention::Stdcall, "qs"),
    ] {
        let mut function = signature(vec![primitive(PrimitiveType::Int)]);
        function.calling_convention = convention;
        let symbol = decorated(
            Vec::new(),
            SymbolName::Identifier {
                name: "f".to_owned(),
            },
            SymbolEntity::Function(function),
        );
        assert_eq!(encode(&symbol).unwrap(), format!("@f$q{token}i"));
    }
    for convention in [CallingConvention::Syscall, CallingConvention::Interrupt] {
        let mut function = signature(vec![primitive(PrimitiveType::Int)]);
        function.calling_convention = convention;
        assert!(
            encode(&decorated(
                Vec::new(),
                SymbolName::Identifier {
                    name: "f".to_owned()
                },
                SymbolEntity::Function(function)
            ))
            .is_err()
        );
    }
    let mut save_registers = signature(Vec::new());
    save_registers.save_registers = true;
    assert!(
        encode(&decorated(
            Vec::new(),
            SymbolName::Identifier {
                name: "f".to_owned()
            },
            SymbolEntity::Function(save_registers)
        ))
        .is_err()
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn constructs_every_recursive_type_and_memory_branch() {
    let named = Type::Named {
        name: vec![identifier("Ns"), identifier("C")],
        provenance: borlandunmangler::NamedTypeProvenance::Ordinary,
        identity: borlandunmangler::NamedTypeIdentity::Known {
            type_node_key: 0,
            compiler_kind: borlandunmangler::NamedTypeCompilerKind::Named17,
            template_declaration_key: None,
        },
    };
    let qualified = Type::Qualified {
        qualifiers: CvQualifiers {
            is_const: true,
            is_volatile: true,
        },
        ty: Box::new(named.clone()),
    };
    let signed = Type::Signedness {
        signedness: borlandunmangler::Signedness::Signed,
        ty: Box::new(primitive(PrimitiveType::Int)),
    };
    let unsigned = Type::Signedness {
        signedness: borlandunmangler::Signedness::Unsigned,
        ty: Box::new(primitive(PrimitiveType::Long)),
    };
    let array = Type::Array {
        dimensions: vec![Some(3), None],
        ty: Box::new(primitive(PrimitiveType::Int)),
    };
    let function_type = Type::Function {
        return_type: Box::new(primitive(PrimitiveType::Int)),
        parameters: vec![primitive(PrimitiveType::Double)],
        variadic: true,
        calling_convention: CallingConvention::Stdcall,
        save_registers: false,
        equality_identity: borlandunmangler::FunctionTypeEqualityIdentity::Known {
            non_emitted_comparison_bits: 0,
            prototype_mismatch_allowed: true,
        },
    };
    let member = Type::MemberPointer {
        class: vec![identifier("C")],
        ty: Box::new(primitive(PrimitiveType::Int)),
        identity: borlandunmangler::MemberPointerIdentity::UnknownFromMangledBytes,
    };
    let cases = [
        (named, "4Ns@C"),
        (qualified, "xw4Ns@C"),
        (signed, "i"),
        (unsigned, "ul"),
        (array, "a3$a0$i"),
        (function_type, "qqsde$i"),
        (member, "M1Ci"),
    ];
    for (ty, token) in cases {
        let symbol = decorated(
            Vec::new(),
            SymbolName::Identifier {
                name: "f".to_owned(),
            },
            SymbolEntity::Function(signature(vec![ty])),
        );
        assert_eq!(encode(&symbol).unwrap(), format!("@f$q{token}"));
    }

    for (family, token) in [
        (IndirectionFamily::Kind11, "p"),
        (IndirectionFamily::Kind13, "n"),
        (IndirectionFamily::Kind14, "up"),
    ] {
        let pointer = Type::Pointer {
            ty: Box::new(primitive(PrimitiveType::Int)),
            indirection_family: family,
            equality_identity: borlandunmangler::PointerTypeEqualityIdentity::Known {
                non_emitted_qualifier_bits: 0,
            },
        };
        let symbol = decorated(
            Vec::new(),
            SymbolName::Identifier {
                name: "f".to_owned(),
            },
            SymbolEntity::Function(signature(vec![pointer])),
        );
        assert_eq!(encode(&symbol).unwrap(), format!("@f$q{token}i"));
    }
    for (family, token) in [
        (IndirectionFamily::Kind11, "r"),
        (IndirectionFamily::Kind13, "m"),
        (IndirectionFamily::Kind14, "um"),
    ] {
        let reference = Type::Reference {
            ty: Box::new(primitive(PrimitiveType::Int)),
            indirection_family: family,
            equality_identity: borlandunmangler::PointerTypeEqualityIdentity::Known {
                non_emitted_qualifier_bits: 0,
            },
        };
        let symbol = decorated(
            Vec::new(),
            SymbolName::Identifier {
                name: "f".to_owned(),
            },
            SymbolEntity::Function(signature(vec![reference])),
        );
        assert_eq!(encode(&symbol).unwrap(), format!("@f$q{token}i"));
    }
}

#[test]
fn constructs_signature_variadic_and_backreference_branches() {
    let compound = Type::Pointer {
        ty: Box::new(primitive(PrimitiveType::Int)),
        indirection_family: IndirectionFamily::Kind11,
        equality_identity: borlandunmangler::PointerTypeEqualityIdentity::Known {
            non_emitted_qualifier_bits: 0,
        },
    };
    let qualified_repeat = Type::ParameterQualified {
        qualifiers: CvQualifiers {
            is_const: true,
            is_volatile: false,
        },
        ty: Box::new(compound.clone()),
    };
    let function = FunctionSignature {
        parameters: vec![compound.clone(), compound, qualified_repeat],
        variadic: true,
        calling_convention: CallingConvention::Cdecl,
        qualifiers: CvQualifiers {
            is_const: true,
            is_volatile: true,
        },
        save_registers: false,
    };
    let symbol = decorated(
        Vec::new(),
        SymbolName::Identifier {
            name: "f".to_owned(),
        },
        SymbolEntity::Function(function),
    );
    assert_eq!(encode(&symbol).unwrap(), "@f$xwqpit1xt1e");
}

#[test]
fn constructs_recovered_unknown_closure_and_kind14_reference_types() {
    let cases = [
        (Type::Unknown, "@f$q?"),
        (
            Type::Reference {
                ty: Box::new(primitive(PrimitiveType::Int)),
                indirection_family: IndirectionFamily::Kind14,
                equality_identity:
                    borlandunmangler::PointerTypeEqualityIdentity::UnknownFromMangledBytes,
            },
            "@f$qumi",
        ),
        (
            Type::Function {
                return_type: Box::new(Type::Unknown),
                parameters: Vec::new(),
                variadic: false,
                calling_convention: CallingConvention::Cdecl,
                save_registers: false,
                equality_identity:
                    borlandunmangler::FunctionTypeEqualityIdentity::UnknownFromMangledBytes,
            },
            "@f$qqv$?",
        ),
        (
            Type::Closure {
                flavor: ClosureFlavor::Near,
                ty: Box::new(primitive(PrimitiveType::Int)),
                identity: borlandunmangler::ClosureIdentity::UnknownFromMangledBytes,
            },
            "@f$qyni",
        ),
        (
            Type::Closure {
                flavor: ClosureFlavor::Far,
                ty: Box::new(primitive(PrimitiveType::Int)),
                identity: borlandunmangler::ClosureIdentity::UnknownFromMangledBytes,
            },
            "@f$qyfi",
        ),
    ];
    for (ty, expected) in cases {
        let symbol = decorated(
            Vec::new(),
            SymbolName::Identifier {
                name: "f".to_owned(),
            },
            SymbolEntity::Function(signature(vec![ty])),
        );
        assert_eq!(encode(&symbol).unwrap(), expected);
        assert_eq!(borlandunmangler::parse(expected).unwrap(), symbol);
        let json = serde_json::to_string(&symbol).unwrap();
        let decoded: BorlandSymbol = serde_json::from_str(&json).unwrap();
        assert_eq!(encode(&decoded).unwrap(), expected);
    }
}

#[test]
fn constructs_every_symbol_name_and_special_entity_branch() {
    for (name, expected) in [
        (SymbolName::Constructor, "@C@$bctr$qv"),
        (SymbolName::Destructor, "@C@$bdtr$qv"),
        (
            SymbolName::Conversion {
                target: primitive(PrimitiveType::Int),
            },
            "@C@$oi$qv",
        ),
    ] {
        let symbol = decorated(
            vec![identifier("C")],
            name,
            SymbolEntity::Function(signature(Vec::new())),
        );
        assert_eq!(encode(&symbol).unwrap(), expected);
    }

    for (flavor, suffix) in [
        (borlandunmangler::CompilerSlotFlavor::Vsn, "vsn"),
        (borlandunmangler::CompilerSlotFlavor::Vsf, "vsf"),
    ] {
        let symbol = decorated(
            vec![identifier("C")],
            SymbolName::AnonymousCompilerSlot {
                index: Some(3),
                provenance: borlandunmangler::CompilerSlotProvenance::CompilerGenerated,
            },
            SymbolEntity::AnonymousCompilerSlot { flavor },
        );
        assert_eq!(encode(&symbol).unwrap(), format!("@C@3${suffix}"));
    }
    let thunk = decorated(
        Vec::new(),
        SymbolName::VirtualThunk,
        SymbolEntity::VirtualThunk {
            format_version: 1,
            calling_convention: CallingConvention::Cdecl,
            owner_adjustment: 0,
            symbol_adjustment: 0x105,
            parameter_adjustment: 0,
        },
    );
    assert_eq!(encode(&thunk).unwrap(), "@$vc1$B0$105$0$");
    let format_two = decorated(
        Vec::new(),
        SymbolName::VirtualThunk,
        SymbolEntity::VirtualThunk {
            format_version: 2,
            calling_convention: CallingConvention::Stdcall,
            owner_adjustment: -10,
            symbol_adjustment: 0x1_0005,
            parameter_adjustment: -1,
        },
    );
    assert_eq!(encode(&format_two).unwrap(), "@$vc2$FFFF6$5$FFFF$");
    let parsed_format_two = borlandunmangler::parse("@$vc2$FFFF6$5$FFFF$").unwrap();
    // The helper deliberately discards high bits and sign. The parsed semantic
    // values are therefore the emitted u16 magnitudes, but re-encoding is exact.
    assert_eq!(encode(&parsed_format_two).unwrap(), "@$vc2$FFFF6$5$FFFF$");

    let compatible = borlandunmangler::parse("@$vc1$FNF6$51$0$").unwrap();
    assert_eq!(encode(&compatible).unwrap(), "@$vc1$FFF0A$51$0$");
    assert_eq!(reemit_lossless(&compatible).unwrap(), "@$vc1$FNF6$51$0$");
    let mismatched = decorated(Vec::new(), SymbolName::TypedDescriptor, SymbolEntity::Data);
    assert!(encode(&mismatched).is_err());
}

#[test]
fn constructs_every_operator_token_with_a_bcc32_valid_arity() {
    let cases = [
        (Operator::Add, "add"),
        (Operator::AddressOf, "adr"),
        (Operator::BitAnd, "and"),
        (Operator::Assign, "asg"),
        (Operator::LogicalAnd, "land"),
        (Operator::LogicalOr, "lor"),
        (Operator::Call, "call"),
        (Operator::FunctionCall, "fnc"),
        (Operator::Comma, "coma"),
        (Operator::Complement, "cmp"),
        (Operator::Decrement, "dec"),
        (Operator::Delete, "dele"),
        (Operator::Divide, "div"),
        (Operator::Equal, "eql"),
        (Operator::GreaterEqual, "geq"),
        (Operator::Greater, "gtr"),
        (Operator::Increment, "inc"),
        (Operator::Dereference, "ind"),
        (Operator::LessEqual, "leq"),
        (Operator::ShiftLeft, "lsh"),
        (Operator::Less, "lss"),
        (Operator::Modulo, "mod"),
        (Operator::Multiply, "mul"),
        (Operator::NotEqual, "neq"),
        (Operator::New, "new"),
        (Operator::LogicalNot, "not"),
        (Operator::BitOr, "or"),
        (Operator::AndAssign, "rand"),
        (Operator::DivideAssign, "rdiv"),
        (Operator::ShiftLeftAssign, "rlsh"),
        (Operator::SubtractAssign, "rmin"),
        (Operator::ModuloAssign, "rmod"),
        (Operator::MultiplyAssign, "rmul"),
        (Operator::OrAssign, "ror"),
        (Operator::AddAssign, "rplu"),
        (Operator::ShiftRightAssign, "rrsh"),
        (Operator::ShiftRight, "rsh"),
        (Operator::XorAssign, "rxor"),
        (Operator::Subtract, "sub"),
        (Operator::Subscript, "subs"),
        (Operator::BitXor, "xor"),
        (Operator::Arrow, "arow"),
        (Operator::ArrowMember, "arwm"),
        (Operator::NewArray, "nwa"),
        (Operator::DeleteArray, "dla"),
    ];
    for (operator, token) in cases {
        let parameters = if matches!(
            operator,
            Operator::AddressOf
                | Operator::FunctionCall
                | Operator::Complement
                | Operator::Decrement
                | Operator::Increment
                | Operator::Dereference
                | Operator::LogicalNot
                | Operator::Arrow
        ) {
            Vec::new()
        } else {
            vec![Type::Primitive {
                primitive: PrimitiveType::Int,
            }]
        };
        let symbol = decorated(
            Vec::new(),
            SymbolName::Operator { operator },
            SymbolEntity::Function(signature(parameters.clone())),
        );
        assert_eq!(
            encode(&symbol).unwrap(),
            format!(
                "@$b{token}$q{}",
                if parameters.is_empty() { "v" } else { "i" }
            )
        );
    }
}

#[test]
fn rejects_operator_tokens_from_the_wrong_bcc32_arity_table() {
    let symbol = decorated(
        Vec::new(),
        SymbolName::Operator {
            operator: Operator::FunctionCall,
        },
        SymbolEntity::Function(signature(vec![Type::Primitive {
            primitive: PrimitiveType::Int,
        }])),
    );
    assert!(encode(&symbol).is_err(), "FunctionCall");
    for operator in [Operator::BitAnd, Operator::Multiply, Operator::Call] {
        let symbol = decorated(
            Vec::new(),
            SymbolName::Operator { operator },
            SymbolEntity::Function(signature(Vec::new())),
        );
        assert!(encode(&symbol).is_err(), "{operator:?}");
    }
}
