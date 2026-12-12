use borlandunmangler::{
    BorlandSymbol, CallingConvention, CompilerTemplateValueNode, CompilerTemplateValueNodePayload,
    CvQualifiers, DecoratedSymbol, FunctionSignature, NamedTypeProvenance, ScopeComponent,
    SymbolEntity, SymbolName, TemplateArgument, Type, UnsupportedCompilerValueIdentity, encode,
    parse,
};

fn recursive_value(
    type_node_key: u64,
    compiler_kind: i16,
    root: u32,
    nodes: Vec<CompilerTemplateValueNode>,
) -> Type {
    Type::Named {
        name: vec![ScopeComponent::Template {
            name: "T".to_owned(),
            arguments: vec![TemplateArgument::UnsupportedCompilerValue {
                compiler_kind: Some(compiler_kind),
                identity: UnsupportedCompilerValueIdentity::KnownRecursiveGraph { root, nodes },
            }],
        }],
        provenance: NamedTypeProvenance::Ordinary,
        identity: borlandunmangler::NamedTypeIdentity::Known {
            type_node_key,
            compiler_kind: borlandunmangler::NamedTypeCompilerKind::Named17,
            template_declaration_key: Some(1),
        },
    }
}

fn function(parameters: Vec<Type>) -> BorlandSymbol {
    BorlandSymbol::Decorated(DecoratedSymbol {
        legacy_uppercase: false,
        scope: Vec::new(),
        name_discriminator: None,
        name: SymbolName::Identifier {
            name: "f".to_owned(),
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

fn kind0() -> CompilerTemplateValueNode {
    CompilerTemplateValueNode {
        compiler_kind: 0,
        payload: CompilerTemplateValueNodePayload::Kind0,
    }
}

fn recursive(kind: i16, next: Option<u32>, child: Option<u32>) -> CompilerTemplateValueNode {
    CompilerTemplateValueNode {
        compiler_kind: kind,
        payload: CompilerTemplateValueNodePayload::Recursive { next, child },
    }
}

#[test]
fn recursive_graph_equality_matches_null_child_and_null_next_rules() {
    let equal_lhs = recursive_value(1, 10, 0, vec![recursive(10, Some(1), None), kind0()]);
    let equal_rhs = recursive_value(2, 10, 0, vec![recursive(10, Some(1), None), kind0()]);
    assert_eq!(
        encode(&function(vec![equal_lhs, equal_rhs])).unwrap(),
        "@f$q4%T$%t1"
    );

    let null_next_lhs = recursive_value(1, 10, 0, vec![recursive(10, None, None)]);
    let null_next_rhs = recursive_value(2, 10, 0, vec![recursive(10, None, None)]);
    assert_eq!(
        encode(&function(vec![null_next_lhs, null_next_rhs])).unwrap(),
        "@f$q4%T$%4%T$%"
    );

    let child = recursive_value(
        1,
        10,
        0,
        vec![recursive(10, Some(1), Some(2)), kind0(), kind0()],
    );
    let no_child = recursive_value(2, 10, 0, vec![recursive(10, Some(1), None), kind0()]);
    assert_eq!(
        encode(&function(vec![child, no_child])).unwrap(),
        "@f$q4%T$%4%T$%"
    );
}

#[test]
fn shared_and_duplicated_subgraphs_are_semantically_equal_and_round_trip_json() {
    let shared = recursive_value(1, 10, 0, vec![recursive(10, Some(1), Some(1)), kind0()]);
    let duplicated = recursive_value(
        2,
        10,
        0,
        vec![recursive(10, Some(1), Some(2)), kind0(), kind0()],
    );
    let symbol = function(vec![shared, duplicated]);
    assert_eq!(encode(&symbol).unwrap(), "@f$q4%T$%t1");

    let json = serde_json::to_string(&symbol).unwrap();
    let decoded: BorlandSymbol = serde_json::from_str(&json).unwrap();
    assert_eq!(encode(&decoded).unwrap(), "@f$q4%T$%t1");
}

#[test]
fn rejects_invalid_recursive_graph_shapes() {
    let invalid = [
        recursive_value(1, 10, 1, vec![recursive(10, None, None)]),
        recursive_value(1, 11, 0, vec![recursive(10, None, None)]),
        recursive_value(1, 10, 0, vec![recursive(10, Some(2), None), kind0()]),
        recursive_value(1, 10, 0, vec![recursive(10, Some(0), None)]),
        recursive_value(
            1,
            10,
            0,
            vec![recursive(10, Some(1), None), kind0(), kind0()],
        ),
        recursive_value(
            1,
            10,
            0,
            vec![CompilerTemplateValueNode {
                compiler_kind: 10,
                payload: CompilerTemplateValueNodePayload::SingleWord { payload_low: 1 },
            }],
        ),
    ];
    for value in invalid {
        assert!(encode(&function(vec![value])).is_err());
    }
}

#[test]
fn deep_recursive_graph_equality_is_stack_safe() {
    const DEPTH: usize = 20_000;
    let mut nodes = Vec::with_capacity(DEPTH + 1);
    for index in 0..DEPTH {
        let linked = Some(u32::try_from(index + 1).unwrap());
        nodes.push(recursive(10, linked, linked));
    }
    nodes.push(kind0());
    let first = recursive_value(1, 10, 0, nodes.clone());
    let second = recursive_value(2, 10, 0, nodes);
    assert_eq!(
        encode(&function(vec![first, second])).unwrap(),
        "@f$q4%T$%t1"
    );
}

#[test]
fn parsed_bare_value_stays_unknown_and_does_not_infer_a_repeat() {
    let parsed = parse("@f$q4%T$%4%T$%").unwrap();
    assert_eq!(encode(&parsed).unwrap(), "@f$q4%T$%4%T$%");
}
