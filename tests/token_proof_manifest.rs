use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

struct ProofRow<'a> {
    id: &'a str,
    token: &'a str,
    status: &'a str,
    proof_kind: &'a str,
    artifact: &'a str,
    proof_match: &'a str,
    ghidra_producer: &'a str,
}

fn rows() -> Vec<ProofRow<'static>> {
    include_str!("bcc32_token_proof_manifest.tsv")
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let fields: Vec<_> = line.split('\t').collect();
            assert_eq!(fields.len(), 7, "bad proof-manifest row: {line}");
            ProofRow {
                id: fields[0],
                token: fields[1],
                status: fields[2],
                proof_kind: fields[3],
                artifact: fields[4],
                proof_match: fields[5],
                ghidra_producer: fields[6],
            }
        })
        .collect()
}

fn winedbg_products() -> BTreeMap<&'static str, BTreeSet<String>> {
    let mut products = BTreeMap::<&str, BTreeSet<String>>::new();
    let mut add = |artifact, product: String| {
        products.entry(artifact).or_default().insert(product);
    };
    for (artifact, product) in [
        ("tests/winedbg/descriptor_unknown.cmd", "@$xt$?"),
        ("tests/winedbg/descriptor_empty_type.cmd", "@$xt$0"),
        ("tests/winedbg/descriptor_ur.cmd", "@$xt$ur"),
        ("tests/winedbg/descriptor_n.cmd", "@$xt$ni"),
        ("tests/winedbg/descriptor_m.cmd", "@$xt$mi"),
        ("tests/winedbg/descriptor_up.cmd", "@$xt$upi"),
        ("tests/winedbg/descriptor_um.cmd", "@$xt$umi"),
        (
            "tests/winedbg/descriptor_up_cv_bits_ignored.cmd",
            "@$xt$upi",
        ),
        (
            "tests/winedbg/descriptor_um_cv_bits_ignored.cmd",
            "@$xt$umi",
        ),
        ("tests/winedbg/descriptor_xp.cmd", "@$xp$i"),
        ("tests/winedbg/closure_yf.cmd", "@takes_closure$qyfpqqri$v"),
        ("tests/winedbg/virtual_table_vsf.cmd", "@Derived@$vsf"),
        (
            "tests/winedbg/unsupported_template_value.cmd",
            "@%CanonicalInt$%@value",
        ),
        (
            "tests/winedbg/empty_prefix_wrapper.cmd",
            "@@pass16_exception_wrapper_probe$qi",
        ),
        ("tests/winedbg/current_function_serial.cmd", "42serial"),
    ] {
        add(artifact, product.to_owned());
    }
    for product in [
        "_$FLA$pass16_exception_wrapper_probe",
        "_$CHZ$pass16_exception_wrapper_probe",
        "_$CatchAB$pass16_exception_wrapper_probe",
        "_$DCZZZZZZ$pass16_exception_wrapper_probe",
        "_$TLAAAAAAB$pass16_exception_wrapper_probe",
        "_$ECTVXLRMXN$pass16_exception_wrapper_probe",
    ] {
        add("tests/winedbg/raw_exception_helper.cmd", product.to_owned());
    }
    for version in ['1', '2'] {
        for dispatch in ['B', 'C', 'D', 'E', 'F'] {
            add(
                "tests/winedbg/virtual_thunk_vc.cmd",
                format!("@$vc{version}${dispatch}0$105$0$"),
            );
        }
    }
    products
}

#[test]
fn every_bcc32_token_and_production_has_an_executable_proof_or_exclusion() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let rows = rows();
    let ids: BTreeSet<_> = rows.iter().map(|row| row.id).collect();
    assert_eq!(ids.len(), rows.len(), "duplicate proof-manifest id");
    assert_eq!(
        rows.len(),
        162,
        "token inventory changed without updating its gate"
    );
    assert_eq!(
        rows.iter().filter(|r| r.id.starts_with("backref.")).count(),
        35
    );
    assert_eq!(
        rows.iter()
            .filter(|r| r.id.starts_with("operator."))
            .count(),
        48
    );
    assert_eq!(
        rows.iter()
            .filter(|r| r.id.starts_with("excluded."))
            .count(),
        10
    );

    let expectations: BTreeSet<_> = include_str!("bcc32_token_expectations.txt")
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| line.split_once('\t').expect("source<TAB>symbol"))
        .collect();
    let debugger_products = winedbg_products();

    for row in rows {
        assert!(!row.token.is_empty(), "{} has no token/production", row.id);
        assert!(
            row.ghidra_producer.starts_with("0x004") && row.ghidra_producer.len() == 10,
            "{} has no cleaned-Ghidra producer address",
            row.id
        );
        assert!(
            manifest.join(row.artifact).is_file(),
            "{} proof artifact does not exist: {}",
            row.id,
            row.artifact
        );
        match (row.status, row.proof_kind) {
            ("allowed", "source_omf") => {
                let source = Path::new(row.artifact)
                    .file_name()
                    .unwrap()
                    .to_str()
                    .unwrap();
                assert!(
                    expectations.iter().any(|(candidate_source, symbol)| {
                        *candidate_source == source && symbol.starts_with(row.proof_match)
                    }),
                    "{} has no matching live BCC32 OMF expectation: {} / {}",
                    row.id,
                    source,
                    row.proof_match
                );
            }
            ("allowed", "winedbg") => assert!(
                debugger_products
                    .get(row.artifact)
                    .is_some_and(|products| products.contains(row.proof_match)),
                "{} has no matching real-producer WineDbg assertion",
                row.id
            ),
            ("allowed", "patched_omf" | "corpus_omf") => {}
            ("excluded", "ghidra_exclusion") => {
                assert!(
                    !row.proof_match.is_empty(),
                    "{} lacks an exclusion reason",
                    row.id
                );
            }
            ("excluded", "winedbg_nonproduct") => assert!(
                debugger_products
                    .get(row.artifact)
                    .is_some_and(|products| products.contains(row.proof_match)),
                "{} has no matching real-producer WineDbg non-product proof",
                row.id
            ),
            pair => panic!("{} has invalid status/proof combination {pair:?}", row.id),
        }
    }
}
