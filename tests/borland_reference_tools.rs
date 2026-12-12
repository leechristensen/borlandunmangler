use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use borlandunmangler::{
    BorlandSymbol, extract_omf_symbols, parse_bcc32_object_symbol, reemit_lossless, render,
};
use sha2::{Digest, Sha256};

const BCC32_SHA256: &str = "69c0ac63d34cdf9c73566d81e92189c68ca17923bd890197c8a80bdd7b6f197f";
const TLIB_SHA256: &str = "4b428febcbc461d8d873e5454635580b644ad930c095cf9d0cb853105fbdd691";
const TDUMP_SHA256: &str = "df89eadcfe5614973c8121bfc1b83afab2e8b55fb4be18aee668a8bcb4112c35";
const BIDSI_SHA256: &str = "027a4eec0098258bd9f8f0c36aa3dcbba933d3ad96da0f5ee3134499cdb4dd96";
const TDUMP_CURSOR_BIDSI_SYMBOL: &str =
    "@TBinaryTreeKiller@0Apply$qn29TBinarySearchTreeBase@BinNodet1";

fn manifest_path(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(relative)
}

fn sha256(path: &Path) -> String {
    format!("{:x}", Sha256::digest(fs::read(path).unwrap()))
}

fn run_wine(program: &Path, arguments: &[&str], directory: &Path) -> Output {
    Command::new(std::env::var_os("BORLAND_WINE").unwrap_or_else(|| "wine".into()))
        .env("WINEDEBUG", "-all")
        .current_dir(directory)
        .arg(program)
        .args(arguments)
        .output()
        .unwrap_or_else(|error| panic!("failed to run {}: {error}", program.display()))
}

fn assert_success(program: &str, output: &Output) {
    assert!(
        output.status.success(),
        "{program} failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn reference_artifacts_have_the_audited_hashes() {
    for (relative, expected) in [
        ("reference/bcc32/bcc32.exe", BCC32_SHA256),
        ("reference/tlib/tlib.exe", TLIB_SHA256),
        ("reference/tdump/tdump.exe", TDUMP_SHA256),
        ("reference/fixtures/bidsi.lib", BIDSI_SHA256),
    ] {
        assert_eq!(sha256(&manifest_path(relative)), expected, "{relative}");
    }
}

#[test]
fn tlib_archive_from_bcc32_objects_is_read_directly() {
    let directory = std::env::temp_dir().join(format!(
        "borlandunmangler-tlib-proof-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir_all(&directory).unwrap();

    for source in ["fixture.cpp", "bcc32_pass2_probe.cpp"] {
        fs::copy(
            manifest_path(&format!("tests/{source}")),
            directory.join(source),
        )
        .unwrap();
        let output = run_wine(
            &manifest_path("reference/bcc32/bcc32.exe"),
            &["-c", "-RT", "-v", source],
            &directory,
        );
        assert_success("BCC32", &output);
    }

    let output = run_wine(
        &manifest_path("reference/tlib/tlib.exe"),
        &[
            "archive.lib",
            "/P32",
            "+fixture.obj",
            "+bcc32_pass2_probe.obj",
        ],
        &directory,
    );
    assert_success("TLIB", &output);

    let library = fs::read(directory.join("archive.lib")).unwrap();
    assert_eq!(library.first(), Some(&0xf0), "missing TLIB LIBHDR");
    let symbols = extract_omf_symbols(&library).unwrap();
    let names = symbols
        .iter()
        .map(|symbol| symbol.name.as_str())
        .collect::<BTreeSet<_>>();
    for expected in [
        "@outer@Base@run$qie",
        "@outer@%Box$tc$ii$3%@method$xqpxcrwl",
        "@%Outer$tp14%Inner$t4NS@X%%@value",
        "@__CreateEasyWin$qv",
    ] {
        assert!(names.contains(expected), "TLIB archive omitted {expected}");
    }

    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn bidsi_fixture_preserves_the_direct_omf_regression_set() {
    let symbols =
        extract_omf_symbols(&fs::read(manifest_path("reference/fixtures/bidsi.lib")).unwrap())
            .unwrap();
    assert_eq!(symbols.len(), 594);
    assert_eq!(
        symbols
            .iter()
            .filter(|symbol| symbol.record_type == 0x88)
            .count(),
        363,
        "unexpected IMPDEF population"
    );

    let decorated = symbols
        .iter()
        .map(|symbol| symbol.name.as_str())
        .filter(|name| name.starts_with('@'))
        .collect::<BTreeSet<_>>();
    assert_eq!(decorated.len(), 488);

    for name in decorated {
        let symbol = parse_bcc32_object_symbol(name)
            .unwrap_or_else(|error| panic!("direct BIDS symbol {name}: {error}"));
        let json = serde_json::to_string(&symbol).unwrap();
        let decoded: BorlandSymbol = serde_json::from_str(&json).unwrap();
        assert_eq!(reemit_lossless(&decoded).unwrap(), name, "{name}");
    }
}

#[test]
#[ignore = "historical TDUMP comparison; BCC32, not TDUMP, defines conformance"]
fn historical_bidsi_tdump_differential_is_reproducible() {
    let fixture = manifest_path("reference/fixtures/bidsi.lib");
    let canonical = fixture.canonicalize().unwrap();
    let wine_path = format!("Z:{}", canonical.display()).replace('/', "\\");
    let tdump = manifest_path("reference/tdump/tdump.exe");

    let raw = run_wine(
        &tdump,
        &["-m", &wine_path],
        Path::new(env!("CARGO_MANIFEST_DIR")),
    );
    assert_success("TDUMP -m", &raw);
    let rendered = run_wine(&tdump, &[&wine_path], Path::new(env!("CARGO_MANIFEST_DIR")));
    assert_success("TDUMP", &rendered);

    let raw_names = String::from_utf8(raw.stdout)
        .unwrap()
        .lines()
        .filter_map(|line| line.trim().strip_prefix("Internal Name: "))
        .filter(|name| name.starts_with('@'))
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let rendered_names = String::from_utf8(rendered.stdout)
        .unwrap()
        .lines()
        .filter_map(|line| line.trim().strip_prefix("Internal Name: "))
        .map(str::to_owned)
        .collect::<Vec<_>>();
    assert_eq!(raw_names.len(), 363);
    assert_eq!(rendered_names.len(), raw_names.len());

    let mut exact = 0;
    let mut structured_discriminators = 0;
    let mut mismatches = Vec::new();
    for (raw_name, tdump_name) in raw_names.iter().zip(rendered_names) {
        let symbol = parse_bcc32_object_symbol(raw_name)
            .unwrap_or_else(|error| panic!("direct BIDS symbol {raw_name}: {error}"));
        let rust_name = render(&symbol);
        structured_discriminators += usize::from(rust_name.contains("[borland#0]"));
        // TDUMP suppresses the encoded `@0` import discriminator. Project it
        // away only in this historical display comparison; the AST and normal
        // Rust renderer deliberately preserve it.
        let tdump_projection = rust_name.replace("[borland#0]", "");
        if tdump_projection == tdump_name {
            exact += 1;
        } else {
            mismatches.push((raw_name.clone(), tdump_projection, tdump_name));
        }
    }
    let mut mismatch_ledger = String::new();
    for (raw_name, rust_name, tdump_name) in &mismatches {
        writeln!(mismatch_ledger, "{raw_name}\t{rust_name}\t{tdump_name}").unwrap();
    }
    let mismatch_sha256 = format!("{:x}", Sha256::digest(mismatch_ledger.as_bytes()));
    let cursor_or_argument = mismatches
        .iter()
        .filter(|(raw_name, _, _)| {
            matches!(
                raw_name.as_str(),
                "@TBinarySearchTreeBase@0RemoveNode$qn29TBinarySearchTreeBase@BinNodei"
                    | "@TBinarySearchTreeBase@0RemNode$qn29TBinarySearchTreeBase@BinNodet1i"
                    | TDUMP_CURSOR_BIDSI_SYMBOL
            )
        })
        .count();
    assert_eq!(structured_discriminators, 325);
    assert_eq!((exact, mismatches.len()), (287, 76));
    assert_eq!(cursor_or_argument, 3);
    assert_eq!(mismatches.len() - cursor_or_argument, 73);
    assert!(
        mismatches
            .iter()
            .any(|mismatch| mismatch.0 == TDUMP_CURSOR_BIDSI_SYMBOL)
    );
    assert_eq!(
        mismatch_sha256,
        "22a11effb48ee3d7a383938ac9c41be4b35efac18e5f7ca667002a6affb0a9bc"
    );
}
