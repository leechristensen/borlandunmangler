use borlandunmangler::{
    BorlandSymbol, CallingConvention, CvQualifiers, DecoratedSymbol, ExceptionHelperTag,
    FunctionSignature, NamedTypeCompilerKind, NamedTypeIdentity, NamedTypeProvenance,
    PrimitiveType, RawExceptionHelperProvenance, ScopeComponent, SymbolEntity, SymbolName,
    TemplateArgument, Type, encode, parse, structured_output,
};

fn int() -> Type {
    Type::Primitive {
        primitive: PrimitiveType::Int,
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
        entity: SymbolEntity::Function(FunctionSignature {
            parameters,
            variadic: false,
            calling_convention: CallingConvention::Cdecl,
            qualifiers: CvQualifiers::default(),
            save_registers: false,
        }),
    })
}

fn named(name: Vec<ScopeComponent>, node: u64, declaration: Option<u64>) -> Type {
    Type::Named {
        name,
        provenance: NamedTypeProvenance::Ordinary,
        identity: NamedTypeIdentity::Known {
            type_node_key: node,
            compiler_kind: NamedTypeCompilerKind::Named17,
            template_declaration_key: declaration,
        },
    }
}

#[test]
fn bcc32_requires_backreferences_for_repeated_cv_primitives() {
    for impossible in ["@f$qxixi", "@f$qwiwi", "@f$qxwixwi"] {
        assert!(parse(impossible).is_err(), "accepted {impossible}");
    }
    for product in [
        "@repeated_qualified$qxixt1",
        "@repeated_volatile$qwiwt1",
        "@repeated_cv$qxwixwt1",
    ] {
        let ast = parse(product).unwrap();
        assert_eq!(encode(&ast).unwrap(), product);
    }

    let mut ast = parse("@f$qxixt1").unwrap();
    let BorlandSymbol::Decorated(DecoratedSymbol {
        entity: SymbolEntity::Function(signature),
        ..
    }) = &mut ast
    else {
        unreachable!()
    };
    signature.parameters[1] = Type::ExplicitParameter {
        qualifiers: CvQualifiers {
            is_const: true,
            is_volatile: false,
        },
        ty: Box::new(int()),
    };
    assert!(encode(&ast).is_err());
}

#[test]
fn unsigned_is_a_finite_primitive_token_family() {
    for impossible in [
        "@f$qud",
        "@f$quf",
        "@f$qug",
        "@f$qub",
        "@f$quv",
        "@f$qu?",
        "@f$qu4bool",
        "@f$qu1C",
        "@f$qua3$i",
    ] {
        assert!(parse(impossible).is_err(), "accepted {impossible}");
    }
    for product in ["@f$quc", "@f$qus", "@f$qui", "@f$qul", "@f$quj"] {
        assert_eq!(encode(&parse(product).unwrap()).unwrap(), product);
    }
    for kind14 in ["@f$qupi", "@f$qumi"] {
        assert_eq!(encode(&parse(kind14).unwrap()).unwrap(), kind14);
    }
}

#[test]
fn named_identity_distinguishes_nodes_from_template_declarations() {
    let ordinary = || {
        vec![ScopeComponent::Identifier {
            name: "C".to_owned(),
        }]
    };
    assert_eq!(
        encode(&function(
            "ordinary_distinct",
            vec![named(ordinary(), 1, None), named(ordinary(), 2, None)],
        ))
        .unwrap(),
        "@ordinary_distinct$q1C1C"
    );
    assert_eq!(
        encode(&function(
            "ordinary_same_node",
            vec![named(ordinary(), 1, None), named(ordinary(), 1, None)],
        ))
        .unwrap(),
        "@ordinary_same_node$q1Ct1"
    );

    let template = || {
        vec![ScopeComponent::Template {
            name: "Box".to_owned(),
            arguments: vec![TemplateArgument::Type { ty: int() }],
        }]
    };
    let encoded = encode(&function(
        "template_declaration",
        vec![named(template(), 1, Some(7)), named(template(), 2, Some(7))],
    ))
    .unwrap();
    assert!(encoded.ends_with("t1"), "{encoded}");

    assert!(
        encode(&function(
            "invalid_template_identity",
            vec![named(ordinary(), 1, Some(7))],
        ))
        .is_err()
    );
}

#[test]
fn raw_exception_helpers_are_structured_for_every_tag_and_serial_boundary() {
    let cases = [
        (ExceptionHelperTag::Fl, 0, "_$FLA$foo"),
        (ExceptionHelperTag::Ch, 25, "_$CHZ$foo"),
        (ExceptionHelperTag::Catch, 26, "_$CatchAB$foo"),
        (ExceptionHelperTag::Dc, 308_915_775, "_$DCZZZZZZ$foo"),
        (ExceptionHelperTag::Tl, 308_915_776, "_$TLAAAAAAB$foo"),
        (ExceptionHelperTag::Ect, u32::MAX, "_$ECTVXLRMXN$foo"),
    ];
    for (tag, serial, spelling) in cases {
        let expected = BorlandSymbol::RawExceptionHelperIdentifier {
            tag,
            serial,
            identifier: "foo".to_owned(),
            provenance: RawExceptionHelperProvenance::CompilerShape,
        };
        let parsed = parse(spelling).unwrap();
        assert_eq!(parsed, expected);
        assert_eq!(encode(&parsed).unwrap(), spelling);
        assert_eq!(structured_output(&parsed).schema_version, 19);
        let json = serde_json::to_string(&parsed).unwrap();
        assert_eq!(
            serde_json::from_str::<BorlandSymbol>(&json).unwrap(),
            parsed
        );
    }

    assert!(matches!(
        parse("_$FLA$not-an-identifier").unwrap(),
        BorlandSymbol::Undecorated { .. }
    ));
    assert!(
        encode(&BorlandSymbol::RawExceptionHelperIdentifier {
            tag: ExceptionHelperTag::Fl,
            serial: 0,
            identifier: "not-an-identifier".to_owned(),
            provenance: RawExceptionHelperProvenance::Bcc32ExceptionBackend,
        })
        .is_err()
    );
}
