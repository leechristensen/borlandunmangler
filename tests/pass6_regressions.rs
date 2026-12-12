use borlandunmangler::{
    BorlandSymbol, CallingConvention, DecoratedSymbol, IndirectionFamily, LegacyLinkerCase,
    LegacyLinkerPrefix, LinkerCompilerOptions, LinkerEmissionFormat, LinkerNameProvenance,
    LinkerSymbolContext, NamedTypeProvenance, PrimitiveType, ScopeComponent, SymbolEntity,
    SymbolName, TemplateArgument, Type, emit_bcc32_linker_name, encode, parse,
};

fn assert_int(ty: &Type) {
    assert!(matches!(
        ty,
        Type::Primitive {
            primitive: PrimitiveType::Int
        }
    ));
}

fn raw_context(convention: CallingConvention) -> LinkerSymbolContext {
    LinkerSymbolContext {
        symbol_class: 0x10,
        is_function: true,
        calling_convention: convention,
        ..LinkerSymbolContext::default()
    }
}

#[test]
fn separate_linker_emission_context_reproduces_textual_and_omf_policies() {
    let options = LinkerCompilerOptions::default();
    assert_eq!(
        emit_bcc32_linker_name(
            "cdecl_name",
            &parse("@cdecl_name$qv").unwrap(),
            raw_context(CallingConvention::Cdecl),
            options,
            LinkerEmissionFormat::Textual,
        )
        .unwrap(),
        b"_cdecl_name"
    );
    let fastcall = emit_bcc32_linker_name(
        "fastcall_name",
        &parse("@fastcall_name$qqrv").unwrap(),
        raw_context(CallingConvention::Fastcall),
        options,
        LinkerEmissionFormat::OmfLengthPrefixed,
    )
    .unwrap();
    assert_eq!(fastcall[0] as usize, fastcall.len() - 1);
    assert_eq!(&fastcall[1..], b"@fastcall_name");

    let mut lowercase = raw_context(CallingConvention::Pascal);
    lowercase.flags = 0x400;
    let mut pascal = parse("@MIXED_PASCAL$qv").unwrap();
    let BorlandSymbol::Decorated(DecoratedSymbol {
        entity: SymbolEntity::Function(signature),
        ..
    }) = &mut pascal
    else {
        unreachable!()
    };
    signature.calling_convention = CallingConvention::Pascal;
    assert_eq!(
        emit_bcc32_linker_name(
            "MIXED_PASCAL",
            &pascal,
            lowercase,
            options,
            LinkerEmissionFormat::Textual,
        )
        .unwrap(),
        b"mixed_pascal"
    );

    let mut bypass = raw_context(CallingConvention::Cdecl);
    bypass.symbol_class = 3;
    bypass.emission_mode = 1;
    let omf = emit_bcc32_linker_name(
        "class_three",
        &parse("@class_three$qv").unwrap(),
        bypass,
        options,
        LinkerEmissionFormat::OmfLengthPrefixed,
    )
    .unwrap();
    assert_eq!(omf[0] as usize, omf.len() - 1);
    assert_eq!(&omf[1..], b"class_three");
}

#[test]
fn linker_emission_context_covers_marker_truncation_class4_and_alternate_alias() {
    let encoded = BorlandSymbol::Decorated(DecoratedSymbol {
        legacy_uppercase: false,
        scope: Vec::new(),
        name_discriminator: None,
        name: SymbolName::Identifier {
            name: "A".repeat(300),
        },
        entity: SymbolEntity::Data,
    });
    let mut marker = LinkerSymbolContext {
        flags: 0x4000,
        ..LinkerSymbolContext::default()
    };
    let text = emit_bcc32_linker_name(
        &"A".repeat(300),
        &encoded,
        marker,
        LinkerCompilerOptions::default(),
        LinkerEmissionFormat::Textual,
    )
    .unwrap();
    assert_eq!(text.len(), 256);
    assert_eq!(text[0], b'@');

    marker.flags = 0;
    marker.symbol_class = 4;
    marker.symbol_address = 0x0123_4567;
    let address = emit_bcc32_linker_name(
        &"A".repeat(300),
        &encoded,
        marker,
        LinkerCompilerOptions {
            enable_cpp_linker_names: false,
            ..LinkerCompilerOptions::default()
        },
        LinkerEmissionFormat::Textual,
    )
    .unwrap();
    assert_eq!(address, b"$hgfedcba");

    let alias = emit_bcc32_linker_name(
        "alternate",
        &parse("@alternate$qqsii").unwrap(),
        LinkerSymbolContext {
            is_function: true,
            calling_convention: CallingConvention::Stdcall,
            emission_mode: 1,
            ..LinkerSymbolContext::default()
        },
        LinkerCompilerOptions {
            use_ordinary_linker_name_mode: false,
            ..LinkerCompilerOptions::default()
        },
        LinkerEmissionFormat::OmfLengthPrefixed,
    )
    .unwrap();
    assert_eq!(alias[0] as usize, alias.len() - 1);
    assert_eq!(&alias[1..], b"_alternate@8");
    let alias_without_underscore = emit_bcc32_linker_name(
        "alternate",
        &parse("@alternate$qqsii").unwrap(),
        LinkerSymbolContext {
            is_function: true,
            calling_convention: CallingConvention::Stdcall,
            emission_mode: 1,
            ..LinkerSymbolContext::default()
        },
        LinkerCompilerOptions {
            prefix_legacy_names_with_underscore: false,
            use_ordinary_linker_name_mode: false,
            ..LinkerCompilerOptions::default()
        },
        LinkerEmissionFormat::OmfLengthPrefixed,
    )
    .unwrap();
    assert_eq!(&alias_without_underscore[1..], b"alternate@8");
}

#[test]
fn linker_builder_invocation_is_separate_from_semantic_name_selection() {
    let c_mode = LinkerCompilerOptions {
        enable_cpp_linker_names: false,
        ..LinkerCompilerOptions::default()
    };

    for (convention, expected) in [
        (CallingConvention::Cdecl, b"_c_mode_cdecl".as_slice()),
        (CallingConvention::Stdcall, b"c_mode_stdcall".as_slice()),
        (CallingConvention::Fastcall, b"@c_mode_fastcall".as_slice()),
    ] {
        let raw = std::str::from_utf8(
            &expected[usize::from(expected[0] == b'_' || expected[0] == b'@')..],
        )
        .unwrap();
        let encoded = parse(&format!(
            "@{raw}${}",
            match convention {
                CallingConvention::Cdecl => "qi",
                CallingConvention::Stdcall => "qqsi",
                CallingConvention::Fastcall => "qqri",
                _ => unreachable!(),
            }
        ))
        .unwrap();
        let output = emit_bcc32_linker_name(
            raw,
            &encoded,
            LinkerSymbolContext {
                is_function: true,
                calling_convention: convention,
                emission_mode: 1,
                ..LinkerSymbolContext::default()
            },
            c_mode,
            LinkerEmissionFormat::Textual,
        )
        .unwrap();
        assert_eq!(output, expected);
    }

    let mode_one = LinkerSymbolContext {
        is_function: true,
        calling_convention: CallingConvention::Stdcall,
        emission_mode: 1,
        ..LinkerSymbolContext::default()
    };
    let encoded = parse("@cpp_mode_one$qqsi").unwrap();
    let ordinary = emit_bcc32_linker_name(
        "cpp_mode_one",
        &encoded,
        mode_one,
        LinkerCompilerOptions::default(),
        LinkerEmissionFormat::OmfLengthPrefixed,
    )
    .unwrap();
    assert_eq!(&ordinary[1..], b"cpp_mode_one");
    let alternate_output = emit_bcc32_linker_name(
        "cpp_mode_one",
        &encoded,
        mode_one,
        LinkerCompilerOptions {
            use_ordinary_linker_name_mode: false,
            ..LinkerCompilerOptions::default()
        },
        LinkerEmissionFormat::OmfLengthPrefixed,
    )
    .unwrap();
    assert_eq!(&alternate_output[1..], b"_cpp_mode_one@4");

    for emission_mode in [0, 2] {
        let semantic = emit_bcc32_linker_name(
            "cpp_mode_one",
            &encoded,
            LinkerSymbolContext {
                emission_mode,
                ..mode_one
            },
            LinkerCompilerOptions {
                use_ordinary_linker_name_mode: false,
                ..LinkerCompilerOptions::default()
            },
            LinkerEmissionFormat::OmfLengthPrefixed,
        )
        .unwrap();
        assert_eq!(&semantic[1..], encode(&encoded).unwrap().as_bytes());
    }
}

#[test]
fn plain_unqualified_types_preserve_global_or_undiscriminated_local_ambiguity() {
    for mangled in ["@Deep@consume$q5Localt1i", "@global_plain$q5Localt1i"] {
        let ast = parse(mangled).unwrap();
        let BorlandSymbol::Decorated(DecoratedSymbol {
            entity: SymbolEntity::Function(signature),
            ..
        }) = &ast
        else {
            panic!("expected function");
        };
        assert!(matches!(
            signature.parameters[0],
            Type::Named {
                provenance: NamedTypeProvenance::OrdinaryOrUndiscriminatedLocal,
                ..
            }
        ));
        assert_eq!(encode(&ast).unwrap(), mangled);
        let json = serde_json::to_string(&ast).unwrap();
        let decoded: BorlandSymbol = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, ast);
        assert_eq!(encode(&decoded).unwrap(), mangled);
    }
}

fn legacy_linker(
    identifier: &str,
    prefix: LegacyLinkerPrefix,
    case: LegacyLinkerCase,
    parameter_slots: Option<u32>,
) -> BorlandSymbol {
    BorlandSymbol::LegacyLinkerName {
        identifier: identifier.to_owned(),
        prefix,
        case,
        parameter_slots,
        provenance: if parameter_slots.is_some() {
            LinkerNameProvenance::Bcc32AlternateAliasBuilder
        } else {
            LinkerNameProvenance::Bcc32LegacyEmitter
        },
    }
}

#[test]
fn structured_legacy_linker_names_cover_bcc32_policies_and_alias_slots() {
    assert_eq!(
        encode(&legacy_linker(
            "cdecl_two",
            LegacyLinkerPrefix::Underscore,
            LegacyLinkerCase::Preserve,
            None,
        ))
        .unwrap(),
        "_cdecl_two"
    );
    assert_eq!(
        encode(&legacy_linker(
            "fastcall_two",
            LegacyLinkerPrefix::At,
            LegacyLinkerCase::Preserve,
            None,
        ))
        .unwrap(),
        "@fastcall_two"
    );
    assert_eq!(
        encode(&legacy_linker(
            "PASCAL_TWO",
            LegacyLinkerPrefix::None,
            LegacyLinkerCase::Preserve,
            None,
        ))
        .unwrap(),
        "PASCAL_TWO"
    );
    assert_eq!(
        encode(&legacy_linker(
            "alternate",
            LegacyLinkerPrefix::Underscore,
            LegacyLinkerCase::Preserve,
            Some(2),
        ))
        .unwrap(),
        "_alternate@8"
    );
}

#[test]
fn structured_linker_output_models_truncation_address_labels_and_serial_prefixes() {
    let long = legacy_linker(
        &"A".repeat(300),
        LegacyLinkerPrefix::Underscore,
        LegacyLinkerCase::Preserve,
        None,
    );
    let encoded = encode(&long).unwrap();
    assert_eq!(encoded.len(), 255);
    assert!(encoded.starts_with('_'));

    let address = BorlandSymbol::AddressDerivedLinkerLabel {
        address: 0x0123_4567,
        provenance: LinkerNameProvenance::Bcc32TextAddressLabel,
    };
    assert_eq!(encode(&address).unwrap(), "$hgfedcba");

    let serial = BorlandSymbol::CurrentFunctionSerialLinkerName {
        serial: 12,
        linker_name: Box::new(legacy_linker(
            "function",
            LegacyLinkerPrefix::None,
            LegacyLinkerCase::Preserve,
            None,
        )),
        provenance: LinkerNameProvenance::Bcc32CurrentFunctionMetadata,
    };
    assert_eq!(encode(&serial).unwrap(), "12function");
    let json = serde_json::to_string(&serial).unwrap();
    assert_eq!(
        encode(&serde_json::from_str::<BorlandSymbol>(&json).unwrap()).unwrap(),
        "12function"
    );
}

#[test]
fn bare_template_separator_models_the_internal_default_value_kind() {
    let mangled = "@%T$%@value";
    let mut ast = parse(mangled).unwrap();
    let BorlandSymbol::Decorated(DecoratedSymbol { scope, .. }) = &ast else {
        panic!("expected decorated symbol");
    };
    let [ScopeComponent::Template { arguments, .. }] = scope.as_slice() else {
        panic!("expected template scope");
    };
    assert!(matches!(
        arguments.as_slice(),
        [TemplateArgument::UnsupportedCompilerValue {
            compiler_kind: None,
            ..
        }]
    ));
    assert_eq!(encode(&ast).unwrap(), mangled);

    {
        let BorlandSymbol::Decorated(DecoratedSymbol { scope, .. }) = &mut ast else {
            unreachable!()
        };
        let [ScopeComponent::Template { arguments, .. }] = scope.as_mut_slice() else {
            unreachable!()
        };
        arguments[0] = TemplateArgument::UnsupportedCompilerValue {
            compiler_kind: Some(4),
            identity: borlandunmangler::UnsupportedCompilerValueIdentity::UnknownFromMangledBytes,
        };
    }
    assert_eq!(encode(&ast).unwrap(), mangled);
    {
        let BorlandSymbol::Decorated(DecoratedSymbol { scope, .. }) = &mut ast else {
            unreachable!()
        };
        let [ScopeComponent::Template { arguments, .. }] = scope.as_mut_slice() else {
            unreachable!()
        };
        arguments[0] = TemplateArgument::UnsupportedCompilerValue {
            compiler_kind: Some(2),
            identity: borlandunmangler::UnsupportedCompilerValueIdentity::UnknownFromMangledBytes,
        };
    }
    assert!(encode(&ast).is_err());
}

#[test]
fn um_is_one_recursive_kind14_reference_parameter() {
    let ast = parse("@f$qumi").unwrap();
    let BorlandSymbol::Decorated(DecoratedSymbol {
        entity: SymbolEntity::Function(signature),
        ..
    }) = &ast
    else {
        panic!("expected function");
    };
    assert_eq!(signature.parameters.len(), 1);
    let Type::Reference {
        ty,
        indirection_family: IndirectionFamily::Kind14,
        ..
    } = &signature.parameters[0]
    else {
        panic!("expected kind-0x14 reference");
    };
    assert_int(ty);
    assert_eq!(encode(&ast).unwrap(), "@f$qumi");
}

#[test]
fn every_length_prefixed_type_name_requires_canonical_decimal() {
    assert!(parse("@f$qM03Fooi").is_err());
    assert!(parse("@f$qM000i").is_err());
    assert_eq!(encode(&parse("@f$qM3Fooi").unwrap()).unwrap(), "@f$qM3Fooi");
}

#[test]
fn semantic_depth_is_bounded_by_the_name_buffer_not_an_arbitrary_128_nodes() {
    let mangled = format!("@deep_239$q{}i", "p".repeat(239));
    let ast = parse(&mangled).unwrap();
    assert_eq!(encode(&ast).unwrap(), mangled);
}

#[test]
fn bcc32_deep_pointer_typedefs_reach_writer_saturation_and_shortening() {
    for (levels, function_name, prefix, digest) in [
        (600, "deep_typedef_600", "@deep_typedef_600$q", "zpaU"),
        (
            8_200,
            "saturation_typedef_8200",
            "@saturation_typedef_8200$q",
            "w9ue",
        ),
    ] {
        let mut ty = Type::Primitive {
            primitive: PrimitiveType::Int,
        };
        for _ in 0..levels {
            ty = Type::Pointer {
                ty: Box::new(ty),
                indirection_family: IndirectionFamily::Kind11,
                equality_identity: borlandunmangler::PointerTypeEqualityIdentity::Known {
                    non_emitted_qualifier_bits: 0,
                },
            };
        }
        let ast = BorlandSymbol::Decorated(DecoratedSymbol {
            legacy_uppercase: false,
            scope: Vec::new(),
            name_discriminator: None,
            name: SymbolName::Identifier {
                name: function_name.to_owned(),
            },
            entity: SymbolEntity::Function(borlandunmangler::FunctionSignature {
                parameters: vec![ty],
                variadic: false,
                calling_convention: CallingConvention::Cdecl,
                qualifiers: borlandunmangler::CvQualifiers::default(),
                save_registers: false,
            }),
        });
        let encoded = encode(&ast).unwrap();
        assert_eq!(encoded.len(), 255);
        assert!(encoded.starts_with(prefix));
        assert!(encoded.ends_with(digest));
    }
}

#[test]
fn bcc32_deep_template_typedef_reproduces_compiler_shortening() {
    let mut ty = Type::Primitive {
        primitive: PrimitiveType::Int,
    };
    for _ in 0..140 {
        ty = Type::Named {
            name: vec![ScopeComponent::Template {
                name: "Wrap".to_owned(),
                arguments: vec![TemplateArgument::Type { ty }],
            }],
            provenance: NamedTypeProvenance::Ordinary,
            identity: borlandunmangler::NamedTypeIdentity::Known {
                type_node_key: 0,
                compiler_kind: borlandunmangler::NamedTypeCompilerKind::Named17,
                template_declaration_key: Some(0),
            },
        };
    }
    let ast = BorlandSymbol::Decorated(DecoratedSymbol {
        legacy_uppercase: false,
        scope: Vec::new(),
        name_discriminator: None,
        name: SymbolName::Identifier {
            name: "deep_template_140".to_owned(),
        },
        entity: SymbolEntity::Function(borlandunmangler::FunctionSignature {
            parameters: vec![ty],
            variadic: false,
            calling_convention: CallingConvention::Cdecl,
            qualifiers: borlandunmangler::CvQualifiers::default(),
            save_registers: false,
        }),
    });
    let encoded = encode(&ast).unwrap();
    assert_eq!(encoded.len(), 255);
    assert!(encoded.starts_with("@deep_template_140$q1574%Wrap$t1562%Wrap$t1550%Wrap"));
    assert!(encoded.ends_with("zbnk"));
}

#[test]
fn explicit_repeats_use_the_same_compiler_equivalence_as_backref_selection() {
    for mangled in [
        "@wild$qa0$ia3$i",
        "@wild_reverse$qa3$ia0$i",
        "@qualified_primitive$qixi",
        "@volatile_primitive$qiwi",
    ] {
        assert!(
            parse(mangled).is_err(),
            "accepted non-producer spelling {mangled}"
        );
    }
}

#[test]
fn local_type_postfix_stays_outside_length_and_before_following_parameters() {
    for (mangled, discriminator) in [
        ("@collision_one$q5Local1@local_collisions$qi@i", "1"),
        ("@collision_two$q5Local2@local_collisions$qi@i", "2"),
    ] {
        let ast = parse(mangled).unwrap();
        let BorlandSymbol::Decorated(DecoratedSymbol {
            entity: SymbolEntity::Function(signature),
            ..
        }) = &ast
        else {
            panic!("expected function");
        };
        assert_eq!(signature.parameters.len(), 2);
        assert!(matches!(
            &signature.parameters[0],
            Type::LocalNamed { name, discriminator: actual, .. }
                if name == "Local" && actual == discriminator
        ));
        assert_int(&signature.parameters[1]);
        assert_eq!(encode(&ast).unwrap(), mangled);
    }
}

#[test]
fn local_type_backreference_resolves_without_swallowing_the_next_parameter() {
    let mangled = "@collision_repeat$q5Local1@local_collisions$qi@t1i";
    let ast = parse(mangled).unwrap();
    let BorlandSymbol::Decorated(DecoratedSymbol {
        entity: SymbolEntity::Function(signature),
        ..
    }) = &ast
    else {
        panic!("expected function");
    };
    assert_eq!(signature.parameters.len(), 3);
    assert!(matches!(signature.parameters[0], Type::LocalNamed { .. }));
    assert!(matches!(
        signature.parameters[1],
        Type::ParameterBackReference { index: 1, .. }
    ));
    assert_int(&signature.parameters[2]);
    assert_eq!(encode(&ast).unwrap(), mangled);

    let json = serde_json::to_string(&ast).unwrap();
    let decoded = serde_json::from_str::<BorlandSymbol>(&json).unwrap();
    assert_eq!(encode(&decoded).unwrap(), mangled);
}
