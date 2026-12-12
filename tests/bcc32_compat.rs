use borlandunmangler::{BorlandSymbol, SymbolEntity, parse, shorten_bcc32};
use pretty_assertions::assert_eq;

const CASES: &[(&str, &str)] = &[
    ("plain_c_symbol", "plain_c_symbol"),
    ("@outer@char_box", "outer::char_box"),
    (
        "@TBinarySearchTreeBase@0Flush$qi",
        "TBinarySearchTreeBase::Flush[borland#0](int)",
    ),
    (
        "@TBinarySearchTreeBase@0RemNode$qn29TBinarySearchTreeBase@BinNodet1i",
        "TBinarySearchTreeBase::RemNode[borland#0](TBinarySearchTreeBase::BinNode*,TBinarySearchTreeBase::BinNode*,int)",
    ),
    ("@outer@use_box$qv", "outer::use_box()"),
    ("@outer@Base@$bdtr$qv", "outer::Base::~Base()"),
    ("@outer@Base@run$qie", "outer::Base::run(int,...)"),
    (
        "@outer@cdecl_function$qipc",
        "outer::cdecl_function(int,char*)",
    ),
    (
        "@outer@stdcall_function$qqsul",
        "outer::stdcall_function(unsigned long) __stdcall",
    ),
    (
        "@outer@fastcall_function$qqrs",
        "outer::fastcall_function(short) __fastcall",
    ),
    (
        "@outer@takes_function$qpqd$iM10outer@Basei",
        "outer::takes_function(int(*)(double),int outer::Base::*)",
    ),
    (
        "@outer@%Box$tc$ii$3%@$bctr$qv",
        "outer::Box<char,3>::Box<char,3>()",
    ),
    (
        "@outer@%Box$tc$ii$3%@$bdtr$qv",
        "outer::Box<char,3>::~Box<char,3>()",
    ),
    (
        "@outer@%Box$tc$ii$3%@$bsubs$qi",
        "outer::Box<char,3>::operator [](int)",
    ),
    (
        "@outer@%Box$tc$ii$3%@$opc$qv",
        "outer::Box<char,3>::operator char*()",
    ),
    (
        "@outer@%Box$tc$ii$3%@method$xqpxcrwl",
        "outer::Box<char,3>::method(const char*,volatile long&) const",
    ),
    ("@$bdele$qpv", "operator delete(void*)"),
    (
        "@$xt$19outer@%Box$tc$ii$3%",
        "__tpdsc__[outer::Box<char,3>]",
    ),
    (
        "@$xt$p19outer@%Box$tc$ii$3%",
        "__tpdsc__[outer::Box<char,3>*]",
    ),
];

#[test]
fn agrees_with_bcc32_fixture() {
    for &(encoded, expected) in CASES {
        let parsed = parse(encoded).unwrap_or_else(|error| panic!("{encoded}: {error}"));
        assert_eq!(parsed.to_string(), expected, "{encoded}");
    }
}

#[test]
fn json_round_trip_preserves_ast_and_rendering() {
    for &(encoded, _) in CASES {
        let parsed = parse(encoded).unwrap();
        let json = serde_json::to_string(&parsed).unwrap();
        let decoded: BorlandSymbol = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, parsed);
        assert_eq!(decoded.to_string(), parsed.to_string());
    }
}

#[test]
fn every_truncation_is_safe() {
    for &(encoded, _) in CASES {
        for end in 0..encoded.len() {
            let _ = parse(&encoded[..end]);
        }
    }
}

#[test]
fn rejects_non_ascii_decorated_names() {
    assert!(parse("@café@f$qv").is_err());
}

#[test]
fn parses_qualified_lengths_using_bcc32_input_bytes() {
    let mangled = "@binary_search$qpp23TS@ShapeInstance@Threadt1rxp23TS@ShapeInstance@Threadpqrxp23TS@ShapeInstance@Threadt1$4bool";
    let parsed = parse(mangled).expect("$4bool return type should parse");
    let BorlandSymbol::Decorated(symbol) = &parsed else {
        panic!("expected decorated symbol");
    };
    let SymbolEntity::Function(signature) = &symbol.entity else {
        panic!("expected function");
    };
    assert_eq!(signature.parameters.len(), 4);
    let json = serde_json::to_string(&parsed).unwrap();
    assert!(json.contains("\"primitive\":\"bool\""));
    assert_eq!(
        parsed.to_string(),
        "binary_search(TS::ShapeInstance::Thread**,TS::ShapeInstance::Thread**,TS::ShapeInstance::Thread* const&,bool(*)(TS::ShapeInstance::Thread* const&,TS::ShapeInstance::Thread* const&))"
    );
}

#[test]
fn matches_bcc32_int64_and_qualifier_encodings() {
    assert_eq!(
        parse("@primitives$qczcucsusiuiluljujfdgb4bool")
            .unwrap()
            .to_string(),
        "primitives(char,signed char,unsigned char,short,unsigned short,int,unsigned int,long,unsigned long,__int64,unsigned __int64,float,double,long double,wchar_t,bool)"
    );
    assert_eq!(
        parse("@indirections$qpipxixt1riM1CiM1Cxwqs$ipa7$ipqde$i")
            .unwrap()
            .to_string(),
        "indirections(int*,const int*,int* const,int&,int C::*,int(C::*)(short) const volatile,int[7]*,int(*)(double,...))"
    );
}

#[test]
fn preserves_bcc32_shortening_as_structured_data() {
    let mangled = format!("@{}zzvx", "A".repeat(250));
    let BorlandSymbol::CompilerShortened {
        retained_prefix,
        digest,
        ..
    } = parse(&mangled).unwrap()
    else {
        panic!("expected compiler-shortened symbol");
    };
    assert_eq!(retained_prefix.len(), 251);
    assert_eq!(digest, "zzvx");
}

#[test]
fn reproduces_bcc32_shortening_digest_from_full_name() {
    for (identifier_length, suffix) in [(248, "zzyG"), (249, "zzw3"), (250, "zzvx")] {
        let full = format!("@{}$qi", "A".repeat(identifier_length));
        assert_eq!(
            shorten_bcc32(&full, 255).unwrap(),
            format!("{}{suffix}", &full[..251])
        );
    }
}

#[test]
fn matches_controlled_bcc32_edge_and_address_template_objects() {
    let emitted = [
        "@takes_enum$q5Color",
        "@takes_arrays$qpa3$a4$ira3$a4$i",
        "@negative_arg$q14%IntArg$ii$-7%",
        "@hex_source_arg$q14%IntArg$ii$42%",
        "@char_arg$q15%CharArg$ic$65%",
        "@bool_arg$q18%BoolArg$i4bool$1%",
        "@enum_arg$q19%EnumArg$i5Color$2%",
        "@default_arg$q18%DefaultArg$tc$ti%",
        "@global_ptr_arg$q31%GlobalPtrArg$gpi$global_value%",
        "@function_ptr_arg$q39%FunctionPtrArg$gpqi$i$target_function%",
        "@member_ptr_arg$q37%MemberPtrArg$mM5Owneri$Owner$member%",
        "@null_global_ptr_arg$q20%GlobalPtrArg$ipi$0%",
    ];
    for mangled in emitted {
        let ast = parse(mangled).unwrap_or_else(|error| panic!("{mangled}: {error}"));
        assert_eq!(borlandunmangler::encode(&ast).unwrap(), mangled);
    }
}

#[test]
fn matches_controlled_bcc32_anonymous_rtti_and_vtable_names() {
    let emitted = [
        "@$xt$p9Generated",
        "@$xt$9Generated",
        "@Generated@3",
        "@Generated@$bctr$qv",
        "@Generated@$bdtr$qv",
        "@Generated@method$qv",
        "@$xt$42__UNNS__bcc_generated_probe@AnonymousClass",
        "@__UNNS__bcc_generated_probe@AnonymousClass@3",
        "@__UNNS__bcc_generated_probe@AnonymousClass@$bdtr$qv",
        "@__UNNS__bcc_generated_probe@AnonymousClass@method$qi",
    ];
    for mangled in emitted {
        let ast = parse(mangled).unwrap_or_else(|error| panic!("{mangled}: {error}"));
        assert_eq!(borlandunmangler::encode(&ast).unwrap(), mangled);
    }
}

#[test]
fn matches_controlled_bcc32_template_static_helpers_and_local_discriminators() {
    let emitted = [
        "@@$cf$@%StaticTemplate$tc%@object",
        "@@$cf$@%StaticTemplate$ti%@object",
        "@$xt$1@local_collisions$qi@Local@",
        "@$xt$2@local_collisions$qi@Local@",
        "@1@local_collisions$qi@Local@3",
        "@2@local_collisions$qi@Local@method$qv",
        "@0@overloaded_local$qd@Local@method$qv",
        "@0@overloaded_local$qi@Local@method$qv",
    ];
    for mangled in emitted {
        let ast = parse(mangled).unwrap_or_else(|error| panic!("{mangled}: {error}"));
        assert_eq!(borlandunmangler::encode(&ast).unwrap(), mangled);
        let json = serde_json::to_string(&ast).unwrap();
        let decoded: BorlandSymbol = serde_json::from_str(&json).unwrap();
        assert_eq!(borlandunmangler::encode(&decoded).unwrap(), mangled);
    }
    let BorlandSymbol::Decorated(helper) = parse(emitted[0]).unwrap() else {
        unreachable!();
    };
    assert_eq!(
        helper.entity,
        SymbolEntity::TemplateStaticDataHelper {
            flavor: borlandunmangler::StaticDataHelperFlavor::Cf,
            wrapped: Box::new(SymbolEntity::Data),
        }
    );
}

#[test]
fn matches_controlled_bcc32_backref_overflow_and_nested_table_reset() {
    let emitted = [
        "@backref_short$q2A02A12A22A32A42A52A62A72A82A92B02B12B22B32B42B52B62B72B82B92C02C12C22C32C42C52C62C72C82C92D02D12D22D32D42D52D6tz2D52D6",
        "@nested_backrefs$q8%A$ii$0%pq8%A$ii$0%t1$it2t1",
    ];
    for mangled in emitted {
        let ast = parse(mangled).unwrap_or_else(|error| panic!("{mangled}: {error}"));
        assert_eq!(borlandunmangler::encode(&ast).unwrap(), mangled);
        let json = serde_json::to_string(&ast).unwrap();
        let decoded: BorlandSymbol = serde_json::from_str(&json).unwrap();
        assert_eq!(borlandunmangler::encode(&decoded).unwrap(), mangled);
    }
}

#[test]
fn matches_controlled_bcc32_wide_integral_template_branch() {
    // Source values 7, 4294967297, and -4294967297 all produce this spelling:
    // BCC32's `$j` branch records the `__int64` type but omits the value.
    for function in ["i64_small", "i64_large", "i64_negative"] {
        let mangled = format!("@{function}$q12%I64Arg$jj$%");
        let ast = parse(&mangled).unwrap();
        assert_eq!(borlandunmangler::encode(&ast).unwrap(), mangled);
        let json = serde_json::to_string(&ast).unwrap();
        let decoded: BorlandSymbol = serde_json::from_str(&json).unwrap();
        assert_eq!(borlandunmangler::encode(&decoded).unwrap(), mangled);
    }
}
