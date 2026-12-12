use borlandunmangler::{
    BorlandSymbol, CvQualifiers, PrimitiveType, ScopeComponent, SymbolEntity, TemplateArgument,
    Type, encode, parse,
};

fn assert_semantic_round_trip(mangled: &str) -> BorlandSymbol {
    let parsed = parse(mangled).unwrap_or_else(|error| panic!("{mangled}: {error}"));
    assert_eq!(encode(&parsed).unwrap(), mangled);

    let json = serde_json::to_string(&parsed).unwrap();
    assert!(!json.contains("original_encoding"));
    let reparsed: BorlandSymbol = serde_json::from_str(&json).unwrap();
    assert_eq!(reparsed, parsed);
    assert_eq!(encode(&reparsed).unwrap(), mangled);
    parsed
}

fn assert_qualified_internal_ur(ty: &Type, expected: CvQualifiers) {
    assert_eq!(
        ty,
        &Type::Qualified {
            qualifiers: expected,
            ty: Box::new(Type::Primitive {
                primitive: PrimitiveType::InternalUr,
            }),
        }
    );
}

#[test]
fn parses_qualified_internal_ur_in_typed_descriptors() {
    for prefix in ["@$xt$", "@$xp$"] {
        for (encoded, qualifiers) in [
            (
                "xur",
                CvQualifiers {
                    is_const: true,
                    is_volatile: false,
                },
            ),
            (
                "wur",
                CvQualifiers {
                    is_const: false,
                    is_volatile: true,
                },
            ),
            (
                "xwur",
                CvQualifiers {
                    is_const: true,
                    is_volatile: true,
                },
            ),
        ] {
            let mangled = format!("{prefix}{encoded}");
            let parsed = assert_semantic_round_trip(&mangled);
            let BorlandSymbol::Decorated(symbol) = parsed else {
                panic!("expected decorated descriptor");
            };
            let SymbolEntity::TypedDescriptor {
                described_type,
                qualifiers: parsed_qualifiers,
                ..
            } = symbol.entity
            else {
                panic!("expected typed descriptor");
            };
            assert_eq!(parsed_qualifiers, qualifiers);
            assert_eq!(
                described_type,
                Type::Primitive {
                    primitive: PrimitiveType::InternalUr,
                }
            );
        }
    }
}

#[test]
fn parses_qualified_internal_ur_in_template_type_arguments() {
    for (encoded, qualifiers) in [
        (
            "xur",
            CvQualifiers {
                is_const: true,
                is_volatile: false,
            },
        ),
        (
            "wur",
            CvQualifiers {
                is_const: false,
                is_volatile: true,
            },
        ),
        (
            "xwur",
            CvQualifiers {
                is_const: true,
                is_volatile: true,
            },
        ),
    ] {
        let mangled = format!("@%UrArg$t{encoded}%@value");
        let parsed = assert_semantic_round_trip(&mangled);
        let BorlandSymbol::Decorated(symbol) = parsed else {
            panic!("expected decorated template symbol");
        };
        let [ScopeComponent::Template { arguments, .. }] = symbol.scope.as_slice() else {
            panic!("expected template scope");
        };
        let [TemplateArgument::Type { ty }] = arguments.as_slice() else {
            panic!("expected one type argument");
        };
        assert_qualified_internal_ur(ty, qualifiers);
    }
}

#[test]
fn parses_qualified_internal_ur_as_nested_function_return() {
    for (encoded, qualifiers) in [
        (
            "xur",
            CvQualifiers {
                is_const: true,
                is_volatile: false,
            },
        ),
        (
            "wur",
            CvQualifiers {
                is_const: false,
                is_volatile: true,
            },
        ),
        (
            "xwur",
            CvQualifiers {
                is_const: true,
                is_volatile: true,
            },
        ),
    ] {
        let mangled = format!("@%FnRet$tqv${encoded}%@value");
        let parsed = assert_semantic_round_trip(&mangled);
        let BorlandSymbol::Decorated(symbol) = parsed else {
            panic!("expected decorated template symbol");
        };
        let [ScopeComponent::Template { arguments, .. }] = symbol.scope.as_slice() else {
            panic!("expected template scope");
        };
        let [
            TemplateArgument::Type {
                ty:
                    Type::Function {
                        return_type,
                        parameters,
                        ..
                    },
            },
        ] = arguments.as_slice()
        else {
            panic!("expected one function type argument");
        };
        assert!(parameters.is_empty());
        assert_qualified_internal_ur(return_type, qualifiers);
    }
}

#[test]
fn parses_qualified_internal_ur_beneath_an_indirection() {
    let parsed = assert_semantic_round_trip("@$xt$pxur");
    let BorlandSymbol::Decorated(symbol) = parsed else {
        panic!("expected decorated descriptor");
    };
    let SymbolEntity::TypedDescriptor {
        described_type: Type::Pointer { ty, .. },
        qualifiers,
        ..
    } = symbol.entity
    else {
        panic!("expected pointer descriptor");
    };
    assert_eq!(qualifiers, CvQualifiers::default());
    assert_qualified_internal_ur(
        &ty,
        CvQualifiers {
            is_const: true,
            is_volatile: false,
        },
    );
}

#[test]
fn rejects_noncanonical_internal_ur_qualifier_order_and_repetition() {
    for mangled in [
        "@$xt$wxur",
        "@$xt$xxur",
        "@$xt$wwur",
        "@$xt$xwxur",
        "@$xt$xwwur",
    ] {
        assert!(parse(mangled).is_err(), "accepted {mangled}");
    }
}
