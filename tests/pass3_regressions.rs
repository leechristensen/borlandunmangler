use borlandunmangler::{
    BorlandSymbol, CallingConvention, CvQualifiers, DecoratedSymbol, DescriptorFlavor,
    ExceptionHelperTag, FunctionSignature, PrimitiveType, ScopeComponent, StaticDataHelperFlavor,
    SymbolEntity, SymbolName, TemplateArgument, Type, encode, parse, reemit_lossless,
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

fn decorated(name: SymbolName, entity: SymbolEntity) -> BorlandSymbol {
    BorlandSymbol::Decorated(DecoratedSymbol {
        legacy_uppercase: false,
        scope: Vec::new(),
        name_discriminator: None,
        name,
        entity,
    })
}

#[test]
fn exact_251_byte_template_is_not_shortened() {
    let mangled = format!("@%T{}$ti%@value", "A".repeat(238));
    assert_eq!(mangled.len(), 251);
    let ast = parse(&mangled).unwrap();
    assert!(matches!(ast, BorlandSymbol::Decorated(_)));
    assert_eq!(encode(&ast).unwrap(), mangled);
    let json = serde_json::to_string(&ast).unwrap();
    let decoded: BorlandSymbol = serde_json::from_str(&json).unwrap();
    assert_eq!(encode(&decoded).unwrap(), mangled);
}

#[test]
fn failed_251_byte_template_requires_explicit_object_provenance() {
    let spelling = format!("@%T{}", "!".repeat(248));
    assert_eq!(spelling.len(), 251);
    assert!(parse(&spelling).is_err());
    assert!(borlandunmangler::parse_bcc32_object_symbol(&spelling).is_err());
    let ast = borlandunmangler::preserve_bcc32_frontend_truncated(&spelling).unwrap();
    assert_eq!(
        ast,
        BorlandSymbol::FrontendTruncated {
            retained_spelling: spelling.clone(),
            provenance: borlandunmangler::FrontendTruncationProvenance::Bcc32Object,
        }
    );
    assert!(encode(&ast).is_err());
    assert_eq!(reemit_lossless(&ast).unwrap(), spelling);
}

#[test]
fn hostile_parser_guard_does_not_limit_semantic_encoder_depth() {
    let mut encoded_type = "i".to_owned();
    for _ in 0..140 {
        let payload = format!("%A$t{encoded_type}%");
        encoded_type = format!("{}{payload}", payload.len());
    }
    let error = parse(&format!("@f$q{encoded_type}")).unwrap_err();
    assert!(matches!(
        error.kind,
        borlandunmangler::ParseErrorKind::NestingLimit
    ));

    let mut ty = primitive(PrimitiveType::Int);
    for _ in 0..140 {
        ty = Type::Named {
            name: vec![ScopeComponent::Template {
                name: "A".to_owned(),
                arguments: vec![TemplateArgument::Type { ty }],
            }],
            provenance: borlandunmangler::NamedTypeProvenance::Ordinary,
            identity: borlandunmangler::NamedTypeIdentity::Known {
                type_node_key: 0,
                compiler_kind: borlandunmangler::NamedTypeCompilerKind::Named17,
                template_declaration_key: None,
            },
        };
    }
    let ast = decorated(
        SymbolName::Identifier {
            name: "f".to_owned(),
        },
        SymbolEntity::Function(signature(vec![ty])),
    );
    assert_eq!(encode(&ast).unwrap().len(), 255);
}

#[test]
fn special_names_require_their_exact_entity_shape() {
    for name in [
        SymbolName::Constructor,
        SymbolName::Destructor,
        SymbolName::Operator {
            operator: borlandunmangler::Operator::Add,
        },
        SymbolName::Conversion {
            target: primitive(PrimitiveType::Int),
        },
    ] {
        assert!(encode(&decorated(name, SymbolEntity::Data)).is_err());
    }

    let mut descriptor = DecoratedSymbol {
        legacy_uppercase: false,
        scope: Vec::new(),
        name_discriminator: None,
        name: SymbolName::TypedDescriptor,
        entity: SymbolEntity::TypedDescriptor {
            described_type: primitive(PrimitiveType::Int),
            qualifiers: CvQualifiers::default(),
            flavor: DescriptorFlavor::Type,
        },
    };
    assert_eq!(
        encode(&BorlandSymbol::Decorated(descriptor.clone())).unwrap(),
        "@$xt$i"
    );
    descriptor.scope.push(ScopeComponent::Identifier {
        name: "ignored".to_owned(),
    });
    assert!(encode(&BorlandSymbol::Decorated(descriptor)).is_err());
}

#[test]
fn structured_exception_helper_prefixes_round_trip() {
    for (tag, serial, expected) in [
        (ExceptionHelperTag::Fl, 0, "@_$FLA$@object"),
        (ExceptionHelperTag::Ch, 25, "@_$CHZ$@object"),
        (ExceptionHelperTag::Catch, 26, "@_$CatchAB$@object"),
        (ExceptionHelperTag::Ect, 676, "@_$ECTAAB$@object"),
    ] {
        let ast = decorated(
            SymbolName::Identifier {
                name: "object".to_owned(),
            },
            SymbolEntity::TemplateStaticDataHelper {
                flavor: StaticDataHelperFlavor::Exception { tag, serial },
                wrapped: Box::new(SymbolEntity::Data),
            },
        );
        assert_eq!(encode(&ast).unwrap(), expected);
        assert_eq!(parse(expected).unwrap(), ast);
        let json = serde_json::to_string(&ast).unwrap();
        assert_eq!(serde_json::from_str::<BorlandSymbol>(&json).unwrap(), ast);
    }
}

#[test]
fn empty_and_internal_address_identifiers_are_semantic() {
    let mangled = "@%Null$gpi$%@value";
    let ast = parse(mangled).unwrap();
    assert_eq!(encode(&ast).unwrap(), mangled);
    let BorlandSymbol::Decorated(DecoratedSymbol {
        scope: template_scope,
        ..
    }) = &ast
    else {
        panic!("expected decorated template");
    };
    let ScopeComponent::Template { arguments, .. } = &template_scope[0] else {
        panic!("expected template scope");
    };
    assert!(matches!(
        arguments[0],
        TemplateArgument::GlobalAddress {
            name: ref target,
            ..
        } if matches!(target.as_ref(), ScopeComponent::EmptyIdentifier)
    ));

    let internal = "@_$AC@data";
    assert_eq!(encode(&parse(internal).unwrap()).unwrap(), internal);

    let templated = "@%Address$gpi$%Owner$ti%%@object";
    assert_eq!(encode(&parse(templated).unwrap()).unwrap(), templated);
}

#[test]
fn reserved_internal_identifiers_and_duplicate_cv_are_rejected() {
    let ambiguous = decorated(
        SymbolName::CompilerGeneratedIdentifier {
            name: "foo$qv".to_owned(),
        },
        SymbolEntity::Data,
    );
    assert!(
        encode(&ambiguous)
            .unwrap_err()
            .message
            .contains("reserved mangling grammar")
    );

    let duplicate_cv = Type::Qualified {
        qualifiers: CvQualifiers {
            is_const: true,
            is_volatile: false,
        },
        ty: Box::new(Type::Qualified {
            qualifiers: CvQualifiers {
                is_const: true,
                is_volatile: false,
            },
            ty: Box::new(primitive(PrimitiveType::Int)),
        }),
    };
    let ast = decorated(
        SymbolName::Identifier {
            name: "f".to_owned(),
        },
        SymbolEntity::Function(signature(vec![duplicate_cv])),
    );
    assert!(
        encode(&ast)
            .unwrap_err()
            .message
            .contains("nested qualifier")
    );
}

#[test]
fn ambiguous_type_tokens_use_provenance_neutral_semantics() {
    let bools = parse("@bool_repeat$q4boolt1").unwrap();
    assert_eq!(encode(&bools).unwrap(), "@bool_repeat$q4boolt1");
    let BorlandSymbol::Decorated(DecoratedSymbol {
        entity: SymbolEntity::Function(signature),
        ..
    }) = bools
    else {
        panic!("expected function");
    };
    assert!(matches!(
        signature.parameters[0],
        Type::Primitive {
            primitive: PrimitiveType::Bool
        }
    ));

    for (mangled, expected) in [
        ("@anonymous$q0", Type::AnonymousOrEmpty),
        ("@unknown$q?", Type::Unknown),
    ] {
        let ast = parse(mangled).unwrap();
        assert_eq!(encode(&ast).unwrap(), mangled);
        let BorlandSymbol::Decorated(DecoratedSymbol {
            entity: SymbolEntity::Function(signature),
            ..
        }) = ast
        else {
            panic!("expected function");
        };
        assert_eq!(signature.parameters[0], expected);
    }
}

#[test]
fn parameter_cv_is_separate_from_the_raw_backreference_type() {
    let mangled = "@qualified_first$qx3Foot1";
    let ast = parse(mangled).unwrap();
    assert_eq!(encode(&ast).unwrap(), mangled);
    let BorlandSymbol::Decorated(DecoratedSymbol {
        entity: SymbolEntity::Function(signature),
        ..
    }) = ast
    else {
        panic!("expected function");
    };
    assert!(matches!(
        signature.parameters[0],
        Type::ParameterQualified {
            qualifiers: CvQualifiers {
                is_const: true,
                is_volatile: false
            },
            ..
        }
    ));
    assert!(matches!(
        &signature.parameters[1],
        Type::ParameterBackReference {
            index: 1,
            ty,
            ..
        } if matches!(ty.as_ref(), Type::Named { .. })
    ));
}
