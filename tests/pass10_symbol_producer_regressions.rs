use borlandunmangler::{BorlandSymbol, Operator, SymbolEntity, SymbolName, encode, parse};

#[test]
fn free_unary_address_and_dereference_keep_special_tokens_with_one_parameter() {
    let cases = [
        ("@$badr$qr11Pass10Unary", Operator::AddressOf),
        ("@$bind$qr11Pass10Unary", Operator::Dereference),
    ];

    for (mangled, expected_operator) in cases {
        let symbol = parse(mangled).unwrap();
        let BorlandSymbol::Decorated(decorated) = &symbol else {
            panic!("expected decorated symbol for {mangled}");
        };
        assert_eq!(
            decorated.name,
            SymbolName::Operator {
                operator: expected_operator,
            }
        );
        let SymbolEntity::Function(signature) = &decorated.entity else {
            panic!("expected function entity for {mangled}");
        };
        assert_eq!(signature.parameters.len(), 1);

        assert_eq!(encode(&symbol).unwrap(), mangled);
        let json = serde_json::to_string(&symbol).unwrap();
        let decoded: BorlandSymbol = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, symbol);
        assert_eq!(encode(&decoded).unwrap(), mangled);
    }
}
