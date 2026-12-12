//! `--ilink-map`: the spelling ilink32 and tlink32 write into MAP files.

use borlandunmangler::{parse, render, render_ilink_map, structured_output};

const FIXTURE: &str = include_str!("fixtures_ilink_map_pairs.tsv");

fn without_global_scope(text: &str) -> &str {
    text.strip_prefix("::").unwrap_or(text)
}

#[test]
fn ilink_map_matches_every_fixture_pair() {
    let mut changed = 0;
    let mut same = 0;
    for line in FIXTURE.lines().filter(|line| !line.starts_with('#')) {
        let columns: Vec<&str> = line.split('\t').collect();
        let [kind, mangled, correct, map] = columns[..] else {
            panic!("bad fixture row {line:?}");
        };
        let symbol = parse(mangled).unwrap();
        assert_eq!(without_global_scope(&render(&symbol)), correct, "{mangled}");
        assert_eq!(render_ilink_map(mangled).unwrap(), map, "{mangled}");
        match kind {
            "changed" => {
                assert_ne!(correct, map, "{mangled}");
                changed += 1;
            }
            "same" => {
                assert_eq!(correct, map, "{mangled}");
                same += 1;
            }
            other => panic!("unknown kind {other}"),
        }
    }
    assert_eq!(changed, 934);
    assert!(same > 300);
}

#[test]
fn byte_after_a_qualified_type_name_is_skipped() {
    // `p` loses its pointer, `u` its unsigned, `r` its reference, a lone `i` vanishes.
    let cases = [
        ("@A@f$qqrp7Net@Barp3Baz", "A::f(Net::Bar*,Baz) __fastcall"),
        ("@A@f$qqrp7Net@Barul", "A::f(Net::Bar*,long) __fastcall"),
        ("@A@f$qqrp7Net@Barr3Baz", "A::f(Net::Bar*,Baz) __fastcall"),
        ("@A@f$qqrr7Net@Bari", "A::f(Net::Bar&) __fastcall"),
        ("@A@f$qqrp3Barp3Baz", "A::f(Bar*,Baz*) __fastcall"),
    ];
    for (mangled, want) in cases {
        assert_eq!(render_ilink_map(mangled).unwrap(), want, "{mangled}");
    }
}

#[test]
fn repeats_copy_the_spelling_that_lost_its_star() {
    assert_eq!(
        render(&parse("@A@f$qqrp7Net@Barp3Bazt2").unwrap()),
        "A::f(Net::Bar*,Baz*,Baz*) __fastcall"
    );
    assert_eq!(
        render_ilink_map("@A@f$qqrp7Net@Barp3Bazt2").unwrap(),
        "A::f(Net::Bar*,Baz,Baz) __fastcall"
    );
}

#[test]
fn cv_on_a_pointer_comes_first_and_ctors_use_the_text_after_the_last_scope() {
    assert_eq!(
        render_ilink_map("@DNet@IPXTransport@getStringFromAddress$qqrxpvpc").unwrap(),
        "DNet::IPXTransport::getStringFromAddress(const void*,char*) __fastcall"
    );
    assert_eq!(
        render_ilink_map("@GridRender@setDetailTable$qqrxpx17GridRender@Detail").unwrap(),
        "GridRender::setDetailTable(const const GridRender::Detail*) __fastcall"
    );
    assert_eq!(
        render_ilink_map("@Persistent@%TaggedClass$t13Hud@HudLayout%@$bdtr$qqrv").unwrap(),
        "Persistent::TaggedClass<Hud::HudLayout>::~HudLayout>() __fastcall"
    );
}

#[test]
fn symbols_without_a_qualified_parameter_render_as_before() {
    for mangled in [
        "@Foo@bar",
        "@Foo@$bctr$qqrv",
        "@$xt$9SimObject",
        "@Foo@run$qqrp3Barp3Baz",
    ] {
        let symbol = parse(mangled).unwrap();
        assert_eq!(
            render_ilink_map(mangled).unwrap(),
            without_global_scope(&render(&symbol)),
            "{mangled}"
        );
    }
}

#[test]
fn json_carries_the_field_only_when_asked() {
    let mangled = "@A@f$qqrp7Net@Barp3Baz";
    let symbol = parse(mangled).unwrap();
    let plain = serde_json::to_value(structured_output(&symbol)).unwrap();
    assert!(plain.get("ilink_map_rendered").is_none());
    let mut output = structured_output(&symbol);
    output.ilink_map_rendered = Some(render_ilink_map(mangled).unwrap());
    let json = serde_json::to_value(&output).unwrap();
    assert_eq!(json["ilink_map_rendered"], "A::f(Net::Bar*,Baz) __fastcall");
    assert_eq!(json["rendered"], "A::f(Net::Bar*,Baz*) __fastcall");
}
