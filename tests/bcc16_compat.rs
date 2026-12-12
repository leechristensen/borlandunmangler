use borlandunmangler::{EncoderTarget, encode_for_target, parse};

// Controlled output from BC5/BIN/bcc.exe (Borland C++ 5.2, 1997-03-19),
// extracted directly from its OMF PUBDEF/EXTDEF records.
const BCC16_NAMES: &[&str] = &[
    "@%Box$ti%@value",
    "@$bnew$qui",
    "@$bdele$qpv",
    "@Ns@C@method$qipxc",
    "@Ns@C@data",
    "@Ns@C@$bctr$qv",
    "@Ns@C@$bdtr$qv",
    "@Ns@C@$oi$xqv",
    "@pointer_forms$qpiniupi",
    "@calling_forms$qi",
    "@cdecl16$qi",
    "@PASCAL16$QI",
    "@fastcall16$qqri",
    "@far_function$qi",
    "@interrupt16$qqiv",
    "@saveregs16$qqgi",
    "@M@method$qc",
    "@member_data$qM1Mi",
    "@member_function$qM1Mqc$i",
];

#[test]
fn controlled_bcc16_names_parse_and_reencode_exactly() {
    for mangled in BCC16_NAMES {
        let ast =
            parse(mangled).unwrap_or_else(|error| panic!("failed to parse {mangled}: {error}"));
        let encoded = encode_for_target(&ast, EncoderTarget::Bcc16)
            .unwrap_or_else(|error| panic!("failed to encode {mangled}: {error}"));
        assert_eq!(encoded, *mangled, "mismatch for {mangled}");
    }
}
