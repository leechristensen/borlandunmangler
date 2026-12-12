use borlandunmangler::{
    BorlandSymbol, LegacyLinkerCase, LegacyLinkerPrefix, LinkerNameProvenance, encode, parse,
};

fn serial(child: BorlandSymbol) -> BorlandSymbol {
    BorlandSymbol::CurrentFunctionSerialLinkerName {
        serial: 7,
        linker_name: Box::new(child),
        provenance: LinkerNameProvenance::Bcc32CurrentFunctionMetadata,
    }
}

fn raw_builder_name(identifier: String) -> BorlandSymbol {
    BorlandSymbol::LegacyLinkerName {
        identifier,
        prefix: LegacyLinkerPrefix::None,
        case: LegacyLinkerCase::Preserve,
        parameter_slots: None,
        provenance: LinkerNameProvenance::Bcc32LegacyEmitter,
    }
}

#[test]
fn serial_rejects_products_of_separate_helper_producers() {
    let mut empty_prefix = parse("@ordinary$qv").unwrap();
    let BorlandSymbol::Decorated(decorated) = &mut empty_prefix else {
        unreachable!();
    };
    let wrapped = decorated.entity.clone();
    decorated.entity = borlandunmangler::SymbolEntity::EmptyPrefixWrapper {
        wrapped: Box::new(wrapped),
    };
    for (label, child) in [
        ("empty prefix", empty_prefix),
        ("template static", parse("@@$cf$@ordinary").unwrap()),
        ("exception helper", parse("@_$FLA$@ordinary").unwrap()),
        ("vsn suffix", parse("@Owner@3$vsn").unwrap()),
        ("vsf suffix", parse("@Owner@3$vsf").unwrap()),
    ] {
        assert!(encode(&serial(child)).is_err(), "accepted {label}");
    }
}

#[test]
fn serial_rejects_direct_products_that_are_not_current_functions() {
    for (label, child) in [
        ("unscoped data", parse("@ordinary").unwrap()),
        ("scoped data", parse("@Scope@ordinary").unwrap()),
        ("typed descriptor", parse("@$xt$i").unwrap()),
        ("virtual thunk", parse("@$vc1$B0$0$0$").unwrap()),
    ] {
        assert!(encode(&serial(child)).is_err(), "accepted {label}");
    }
}

#[test]
fn serial_accepts_direct_semantic_and_exact_raw_builder_products() {
    assert_eq!(
        encode(&serial(parse("@ordinary$qv").unwrap())).unwrap(),
        "7@ordinary$qv"
    );
    assert_eq!(
        encode(&serial(raw_builder_name("ordinary".to_owned()))).unwrap(),
        "7ordinary"
    );
    assert_eq!(
        encode(&serial(parse("@Owner@$bctr$qv").unwrap())).unwrap(),
        "7@Owner@$bctr$qv"
    );
}

#[test]
fn serial_raw_builder_child_uses_writer_limit_not_linker_sink_limit() {
    let raw = "r".repeat(300);
    assert_eq!(
        encode(&serial(raw_builder_name(raw.clone()))).unwrap(),
        format!("7{raw}")
    );

    let saturated = "s".repeat(9000);
    let encoded = encode(&serial(raw_builder_name(saturated))).unwrap();
    assert_eq!(encoded.len(), 1 + 8192);
    assert!(encoded.starts_with('7'));
    assert!(encoded[1..].bytes().all(|byte| byte == b's'));
}

#[test]
fn serial_signed_decimal_boundaries_remain_exact() {
    for (serial_value, prefix) in [
        (0x7fff_ffff, "2147483647"),
        (0x8000_0000, "-2147483648"),
        (u32::MAX, "-1"),
    ] {
        let symbol = BorlandSymbol::CurrentFunctionSerialLinkerName {
            serial: serial_value,
            linker_name: Box::new(raw_builder_name("f".to_owned())),
            provenance: LinkerNameProvenance::Bcc32CurrentFunctionMetadata,
        };
        assert_eq!(encode(&symbol).unwrap(), format!("{prefix}f"));
    }
}
