use borlandunmangler::{
    BorlandSymbol, CallingConvention, ClosureFlavor, Operator, PrimitiveType, Signedness,
    SymbolEntity, SymbolName, Type, encode, parse,
};

fn function(mangled: &str) -> borlandunmangler::FunctionSignature {
    let BorlandSymbol::Decorated(symbol) = parse(mangled).unwrap() else {
        panic!("{mangled}: expected decorated symbol");
    };
    let SymbolEntity::Function(signature) = symbol.entity else {
        panic!("{mangled}: expected function");
    };
    signature
}

fn assert_lossless(mangled: &str) -> BorlandSymbol {
    let parsed = parse(mangled).unwrap_or_else(|error| panic!("{mangled}: {error}"));
    assert_eq!(encode(&parsed).unwrap(), mangled, "{mangled}");
    let json = serde_json::to_string(&parsed).unwrap();
    let decoded: BorlandSymbol = serde_json::from_str(&json).unwrap();
    assert_eq!(encode(&decoded).unwrap(), mangled, "JSON: {mangled}");
    parsed
}

fn assert_structured(mangled: &str) -> BorlandSymbol {
    let parsed = parse(mangled).unwrap_or_else(|error| panic!("{mangled}: {error}"));
    let json = serde_json::to_string(&parsed).unwrap();
    let decoded: BorlandSymbol = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, parsed);
    parsed
}

#[test]
fn every_primitive_and_signedness_token() {
    let cases = [
        ('b', PrimitiveType::Wchar),
        ('c', PrimitiveType::Char),
        ('d', PrimitiveType::Double),
        ('f', PrimitiveType::Float),
        ('g', PrimitiveType::LongDouble),
        ('i', PrimitiveType::Int),
        ('j', PrimitiveType::Int64),
        ('l', PrimitiveType::Long),
        ('s', PrimitiveType::Short),
    ];
    for (token, expected) in cases {
        let mangled = format!("@f$q{token}");
        let parameter = function(&mangled).parameters.remove(0);
        assert_eq!(
            parameter,
            Type::Primitive {
                primitive: expected
            },
            "{token}"
        );
        assert_lossless(&mangled);
    }
    assert!(function("@f$qv").parameters.is_empty());
    assert!(function("@f$qie").variadic); // `e`: ellipsis in an argument list.

    let mangled = "@f$qui";
    let parameter = function(mangled).parameters.remove(0);
    assert!(matches!(
        parameter,
        Type::Signedness {
            signedness: Signedness::Unsigned,
            ..
        }
    ));
    let ast = assert_structured(mangled);
    assert_eq!(encode(&ast).unwrap(), mangled);
    assert!(parse("@f$qzi").is_err());
}

#[test]
fn every_cv_indirection_memory_array_and_function_type_token() {
    let cases = [
        "@f$qxi",      // x: const
        "@f$qwi",      // w: volatile
        "@f$qxwi",     // combined cv
        "@f$qpi",      // p: pointer
        "@f$qri",      // r: reference
        "@f$qa7$i",    // a: array with bound
        "@f$qa0$i",    // unsized array
        "@f$qpqd$i",   // pointer to function returning int
        "@f$qM1Ci",    // M: data-member pointer
        "@f$qM1Cqs$i", // member-function pointer
        "@f$q1C",      // decimal length-prefixed named type
    ];
    for mangled in cases {
        assert_lossless(mangled);
    }
    assert_structured("@f$qmi");
    assert_structured("@f$qni");
    assert_structured("@f$qit1"); // decoder accepts it; BCC32 does not backref primitives.
    assert_lossless("@f$qupi");
    let BorlandSymbol::Decorated(symbol) = assert_lossless("@f$qumi") else {
        unreachable!()
    };
    let SymbolEntity::Function(signature) = symbol.entity else {
        unreachable!()
    };
    assert!(matches!(
        &signature.parameters[0],
        Type::Reference {
            indirection_family: borlandunmangler::IndirectionFamily::Kind14,
            ty,
            ..
        } if matches!(ty.as_ref(), Type::Primitive { primitive: PrimitiveType::Int })
    ));
    assert_eq!(signature.parameters.len(), 1);
    let BorlandSymbol::Decorated(symbol) = assert_lossless("@f$quri") else {
        unreachable!()
    };
    let SymbolEntity::Function(signature) = symbol.entity else {
        unreachable!()
    };
    assert!(matches!(
        &signature.parameters[0],
        Type::Primitive {
            primitive: PrimitiveType::InternalUr
        }
    ));
    assert_eq!(signature.parameters.len(), 2);
}

#[test]
fn unknown_and_closure_tokens_are_semantic_and_lossless() {
    assert_lossless("@f$q?");
    for (mangled, expected) in [
        ("@f$qyni", ClosureFlavor::Near),
        ("@f$qyfi", ClosureFlavor::Far),
        ("@takes_closure$qynpqqri$v", ClosureFlavor::Near),
        ("@takes_returning_closure$qynpqqrpc$i", ClosureFlavor::Near),
    ] {
        let BorlandSymbol::Decorated(symbol) = assert_lossless(mangled) else {
            unreachable!()
        };
        let SymbolEntity::Function(signature) = symbol.entity else {
            unreachable!()
        };
        assert!(matches!(
            &signature.parameters[0],
            Type::Closure { flavor, .. } if *flavor == expected
        ));
    }
}

#[test]
fn top_level_returns_are_rejected_and_nested_returns_are_required() {
    assert!(parse("@f$qv$i").is_err());
    assert!(parse("@f$qqv").is_err());
    assert_lossless("@f$qqv$i");
    assert_lossless("@f$qqv$?");
}

#[test]
fn every_calling_convention_and_saveregs_token() {
    let cases = [
        ("@f$qqpi", CallingConvention::Pascal, false),
        ("@f$qqri", CallingConvention::Fastcall, false),
        ("@f$qqfi", CallingConvention::Fortran, false),
        ("@f$qqsi", CallingConvention::Stdcall, false),
    ];
    for (mangled, convention, save_registers) in cases {
        let signature = function(mangled);
        assert_eq!(signature.calling_convention, convention, "{mangled}");
        assert_eq!(signature.save_registers, save_registers, "{mangled}");
        if convention == CallingConvention::Pascal {
            let ast = assert_structured(mangled);
            assert_eq!(encode(&ast).unwrap(), "@f$qi");
        } else {
            assert_lossless(mangled);
        }
    }
    assert_eq!(
        function("@f$qqci").calling_convention,
        CallingConvention::Cdecl
    );
    assert_structured("@f$qqci");
    for decoder_only in ["@f$qqyi", "@f$qqii", "@f$qqgi"] {
        let ast = assert_structured(decoder_only);
        assert!(encode(&ast).is_err());
    }
}

#[test]
fn every_operator_token() {
    let cases = [
        ("add", Operator::Add),
        ("adr", Operator::AddressOf),
        ("and", Operator::BitAnd),
        ("asg", Operator::Assign),
        ("land", Operator::LogicalAnd),
        ("lor", Operator::LogicalOr),
        ("call", Operator::Call),
        ("fnc", Operator::FunctionCall),
        ("coma", Operator::Comma),
        ("cmp", Operator::Complement),
        ("dec", Operator::Decrement),
        ("dele", Operator::Delete),
        ("div", Operator::Divide),
        ("eql", Operator::Equal),
        ("geq", Operator::GreaterEqual),
        ("gtr", Operator::Greater),
        ("inc", Operator::Increment),
        ("ind", Operator::Dereference),
        ("leq", Operator::LessEqual),
        ("lsh", Operator::ShiftLeft),
        ("lss", Operator::Less),
        ("mod", Operator::Modulo),
        ("mul", Operator::Multiply),
        ("neq", Operator::NotEqual),
        ("new", Operator::New),
        ("not", Operator::LogicalNot),
        ("or", Operator::BitOr),
        ("rand", Operator::AndAssign),
        ("rdiv", Operator::DivideAssign),
        ("rlsh", Operator::ShiftLeftAssign),
        ("rmin", Operator::SubtractAssign),
        ("rmod", Operator::ModuloAssign),
        ("rmul", Operator::MultiplyAssign),
        ("ror", Operator::OrAssign),
        ("rplu", Operator::AddAssign),
        ("rrsh", Operator::ShiftRightAssign),
        ("rsh", Operator::ShiftRight),
        ("rxor", Operator::XorAssign),
        ("sub", Operator::Subtract),
        ("subs", Operator::Subscript),
        ("xor", Operator::BitXor),
        ("arow", Operator::Arrow),
        ("arwm", Operator::ArrowMember),
        ("nwa", Operator::NewArray),
        ("dla", Operator::DeleteArray),
    ];
    for (token, expected) in cases {
        let mangled = format!(
            "@$b{token}$q{}",
            if matches!(
                expected,
                Operator::BitAnd | Operator::Call | Operator::Multiply
            ) {
                "i"
            } else {
                "v"
            }
        );
        let BorlandSymbol::Decorated(symbol) = assert_lossless(&mangled) else {
            unreachable!();
        };
        assert_eq!(
            symbol.name,
            SymbolName::Operator { operator: expected },
            "{token}"
        );
    }
    for mangled in ["@C@$bctr$qv", "@C@$bdtr$qv", "@$oi$qv"] {
        assert_lossless(mangled);
    }
}

#[test]
fn every_template_argument_and_compiler_special_token() {
    let cases = [
        "@%Box$ti%@value",        // $t: type argument
        "@%Box$ii$7%@value",      // $i: integral argument
        "@%Box$gpi$glob%@value",  // $g: global-address argument
        "@%Box$mM1Ci$C$x%@value", // $m: member-address argument
        "@$xt$i",                 // typed descriptor
        "@$xt$xi",                // qualified typed descriptor
        "@$xp$i",                 // published-metadata typed descriptor
        "@$vc1$B0$105$0$",        // virtual thunk descriptor
        "@C@0$vsn",               // anonymous compiler slot
        "@C@1$vsf",
    ];
    for mangled in cases {
        assert_lossless(mangled);
    }
}
