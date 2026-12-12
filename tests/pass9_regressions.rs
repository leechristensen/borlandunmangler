use borlandunmangler::{
    BorlandSymbol, CallingConvention, CvQualifiers, DecoratedSymbol, FunctionSignature,
    GlobalAddressIdentity, IndirectionFamily, MemberAddressIdentity, NamedTypeProvenance,
    PrimitiveType, ScopeComponent, SymbolEntity, SymbolName, TemplateArgument, Type,
    UnsupportedCompilerValueIdentity, encode,
};

fn identifier(name: &str) -> ScopeComponent {
    ScopeComponent::Identifier {
        name: name.to_owned(),
    }
}

fn primitive(primitive: PrimitiveType) -> Type {
    Type::Primitive { primitive }
}

fn with_named_node(mut ty: Type, type_node_key: u64) -> Type {
    let Type::Named {
        identity:
            borlandunmangler::NamedTypeIdentity::Known {
                type_node_key: key,
                template_declaration_key,
                ..
            },
        ..
    } = &mut ty
    else {
        panic!("expected producer-known named type");
    };
    *key = type_node_key;
    *template_declaration_key = Some(1);
    ty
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

fn pointer(ty: Type) -> Type {
    Type::Pointer {
        ty: Box::new(ty),
        indirection_family: IndirectionFamily::Kind11,
        equality_identity: borlandunmangler::PointerTypeEqualityIdentity::Known {
            non_emitted_qualifier_bits: 0,
        },
    }
}

fn deep_pointer(levels: usize) -> Type {
    let mut ty = primitive(PrimitiveType::Int);
    for _ in 0..levels {
        ty = pointer(ty);
    }
    ty
}

fn callback(parameter: Type) -> Type {
    pointer(Type::Function {
        return_type: Box::new(primitive(PrimitiveType::Void)),
        parameters: vec![parameter],
        variadic: false,
        calling_convention: CallingConvention::Cdecl,
        save_registers: false,
        equality_identity: borlandunmangler::FunctionTypeEqualityIdentity::Known {
            non_emitted_comparison_bits: 0,
            prototype_mismatch_allowed: true,
        },
    })
}

#[test]
fn nested_function_equivalence_ignores_parameter_node_cv_only() {
    let plain = callback(pointer(primitive(PrimitiveType::Int)));
    let parameter_const = callback(Type::ParameterQualified {
        qualifiers: CvQualifiers {
            is_const: true,
            is_volatile: false,
        },
        ty: Box::new(pointer(primitive(PrimitiveType::Int))),
    });
    assert_eq!(
        encode(&function(
            "plain_then_const",
            vec![plain.clone(), parameter_const.clone()]
        ))
        .unwrap(),
        "@plain_then_const$qpqpi$vt1"
    );
    assert_eq!(
        encode(&function("const_then_plain", vec![parameter_const, plain])).unwrap(),
        "@const_then_plain$qpqxpi$vt1"
    );

    let const_pointee = callback(pointer(Type::Qualified {
        qualifiers: CvQualifiers {
            is_const: true,
            is_volatile: false,
        },
        ty: Box::new(primitive(PrimitiveType::Int)),
    }));
    let parameter_const = callback(Type::ParameterQualified {
        qualifiers: CvQualifiers {
            is_const: true,
            is_volatile: false,
        },
        ty: Box::new(pointer(primitive(PrimitiveType::Int))),
    });
    assert_eq!(
        encode(&function(
            "top_const_vs_pointee",
            vec![parameter_const, const_pointee]
        ))
        .unwrap(),
        "@top_const_vs_pointee$qpqxpi$vpqpxi$v"
    );
}

fn global_address_type(
    template: &str,
    emitted: &str,
    qualified_target: &[&str],
    payload_discriminator: u32,
) -> Type {
    Type::Named {
        name: vec![ScopeComponent::Template {
            name: template.to_owned(),
            arguments: vec![TemplateArgument::GlobalAddress {
                ty: pointer(primitive(PrimitiveType::Int)),
                name: Box::new(identifier(emitted)),
                identity: GlobalAddressIdentity::Known {
                    qualified_target: qualified_target
                        .iter()
                        .map(|part| identifier(part))
                        .collect(),
                    payload_discriminator,
                },
            }],
        }],
        provenance: NamedTypeProvenance::Ordinary,
        identity: borlandunmangler::NamedTypeIdentity::Known {
            type_node_key: 0,
            compiler_kind: borlandunmangler::NamedTypeCompilerKind::Named17,
            template_declaration_key: Some(1),
        },
    }
}

#[test]
fn hidden_global_address_identity_controls_backreferences_without_emitting() {
    let zero = global_address_type("GlobalPointerArg", "ga_array", &["ga_array"], 0);
    let one = global_address_type("GlobalPointerArg", "ga_array", &["ga_array"], 1);
    let one_again = with_named_node(one.clone(), 1);
    assert_eq!(
        encode(&function("repeated_offsets", vec![zero, one, one_again])).unwrap(),
        "@repeated_offsets$q31%GlobalPointerArg$gpi$ga_array%31%GlobalPointerArg$gpi$ga_array%t2"
    );

    let first = global_address_type(
        "ScopedGlobalPointerArg",
        "duplicated",
        &["FirstAddressScope", "duplicated"],
        0,
    );
    let second = global_address_type(
        "ScopedGlobalPointerArg",
        "duplicated",
        &["SecondAddressScope", "duplicated"],
        0,
    );
    let second_again = with_named_node(second.clone(), 1);
    assert_eq!(
        encode(&function(
            "repeated_scoped",
            vec![first, second, second_again]
        ))
        .unwrap(),
        "@repeated_scoped$q39%ScopedGlobalPointerArg$gpi$duplicated%39%ScopedGlobalPointerArg$gpi$duplicated%t2"
    );
}

fn member_address_type(scope: &str) -> Type {
    Type::Named {
        name: vec![ScopeComponent::Template {
            name: "DerivedMemberArg".to_owned(),
            arguments: vec![TemplateArgument::MemberAddress {
                ty: Type::MemberPointer {
                    class: vec![identifier("DerivedOwners")],
                    ty: Box::new(primitive(PrimitiveType::Int)),
                    identity: borlandunmangler::MemberPointerIdentity::UnknownFromMangledBytes,
                },
                owner: Box::new(identifier("Owner")),
                member: Box::new(identifier("duplicated")),
                identity: MemberAddressIdentity::Known {
                    qualified_member: vec![
                        identifier(scope),
                        identifier("Owner"),
                        identifier("duplicated"),
                    ],
                },
            }],
        }],
        provenance: NamedTypeProvenance::Ordinary,
        identity: borlandunmangler::NamedTypeIdentity::Known {
            type_node_key: 0,
            compiler_kind: borlandunmangler::NamedTypeCompilerKind::Named17,
            template_declaration_key: Some(1),
        },
    }
}

#[test]
fn hidden_member_identity_controls_backreferences_without_emitting() {
    let first = member_address_type("FirstMemberScope");
    let second = member_address_type("SecondMemberScope");
    let second_again = with_named_node(second.clone(), 1);
    assert_eq!(
        encode(&function(
            "repeated_member_targets",
            vec![first, second, second_again]
        ))
        .unwrap(),
        "@repeated_member_targets$q54%DerivedMemberArg$mM13DerivedOwnersi$Owner$duplicated%54%DerivedMemberArg$mM13DerivedOwnersi$Owner$duplicated%t2"
    );
}

#[test]
fn unknown_hidden_template_values_never_infer_backreferences() {
    let unknown_global = Type::Named {
        name: vec![ScopeComponent::Template {
            name: "G".to_owned(),
            arguments: vec![TemplateArgument::GlobalAddress {
                ty: pointer(primitive(PrimitiveType::Int)),
                name: Box::new(identifier("x")),
                identity: GlobalAddressIdentity::UnknownFromMangledBytes,
            }],
        }],
        provenance: NamedTypeProvenance::Ordinary,
        identity: borlandunmangler::NamedTypeIdentity::Known {
            type_node_key: 0,
            compiler_kind: borlandunmangler::NamedTypeCompilerKind::Named17,
            template_declaration_key: Some(1),
        },
    };
    assert_eq!(
        encode(&function(
            "unknown_global",
            vec![unknown_global.clone(), with_named_node(unknown_global, 1)]
        ))
        .unwrap(),
        "@unknown_global$q9%G$gpi$x%9%G$gpi$x%"
    );

    let unknown_default = Type::Named {
        name: vec![ScopeComponent::Template {
            name: "T".to_owned(),
            arguments: vec![TemplateArgument::UnsupportedCompilerValue {
                compiler_kind: None,
                identity: UnsupportedCompilerValueIdentity::UnknownFromMangledBytes,
            }],
        }],
        provenance: NamedTypeProvenance::Ordinary,
        identity: borlandunmangler::NamedTypeIdentity::Known {
            type_node_key: 0,
            compiler_kind: borlandunmangler::NamedTypeCompilerKind::Named17,
            template_declaration_key: Some(1),
        },
    };
    assert_eq!(
        encode(&function(
            "unknown_defaults",
            vec![unknown_default.clone(), with_named_node(unknown_default, 1)]
        ))
        .unwrap(),
        "@unknown_defaults$q4%T$%4%T$%"
    );
}

fn internal_kind8(payload_low: u32, payload_high: u32) -> Type {
    Type::Named {
        name: vec![ScopeComponent::Template {
            name: "T".to_owned(),
            arguments: vec![TemplateArgument::UnsupportedCompilerValue {
                compiler_kind: Some(8),
                identity: UnsupportedCompilerValueIdentity::KnownWords {
                    payload_low,
                    payload_high,
                },
            }],
        }],
        provenance: NamedTypeProvenance::Ordinary,
        identity: borlandunmangler::NamedTypeIdentity::Known {
            type_node_key: 0,
            compiler_kind: borlandunmangler::NamedTypeCompilerKind::Named17,
            template_declaration_key: Some(1),
        },
    }
}

#[test]
fn known_internal_kind8_words_control_equality_but_emit_no_body() {
    let first = internal_kind8(1, 2);
    let second = internal_kind8(3, 4);
    let second_again = with_named_node(second.clone(), 1);
    assert_eq!(
        encode(&function(
            "known_defaults",
            vec![first, second, second_again]
        ))
        .unwrap(),
        "@known_defaults$q4%T$%4%T$%t2"
    );

    let invalid = Type::Named {
        name: vec![ScopeComponent::Template {
            name: "T".to_owned(),
            arguments: vec![TemplateArgument::UnsupportedCompilerValue {
                compiler_kind: Some(4),
                identity: UnsupportedCompilerValueIdentity::KnownWords {
                    payload_low: 1,
                    payload_high: 2,
                },
            }],
        }],
        provenance: NamedTypeProvenance::Ordinary,
        identity: borlandunmangler::NamedTypeIdentity::Known {
            type_node_key: 0,
            compiler_kind: borlandunmangler::NamedTypeCompilerKind::Named17,
            template_declaration_key: Some(1),
        },
    };
    assert!(encode(&function("invalid_known_default", vec![invalid])).is_err());
}

#[test]
fn repeated_8200_pointer_types_compare_without_recursive_stack_growth() {
    let encoded = encode(&function(
        "saturation_repeat_8200",
        vec![deep_pointer(8_200), deep_pointer(8_200)],
    ))
    .unwrap();
    assert_eq!(encoded.len(), 255);
    assert!(encoded.starts_with("@saturation_repeat_8200$q"));
    assert!(encoded.ends_with("w9ue"));
}
