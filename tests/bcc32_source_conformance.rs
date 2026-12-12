use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

fn compiler() -> Option<PathBuf> {
    std::env::var_os("BORLAND_BCC32")
        .map(PathBuf::from)
        .or_else(|| {
            let vendored = Path::new(env!("CARGO_MANIFEST_DIR")).join("reference/bcc32/bcc32.exe");
            vendored.is_file().then_some(vendored)
        })
}

fn compile_and_extract(source: &str, directory: &Path) -> BTreeSet<String> {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    if let Some(generated) = generated_depth_source(source) {
        fs::write(directory.join(source), generated).unwrap();
    } else {
        fs::copy(manifest.join("tests").join(source), directory.join(source)).unwrap();
    }
    let mut compiler = compiler().expect("checked before compiling");
    if source == "bcc32_pass16_exception_wrapper_probe.cpp" {
        // Cleaned BCC32 5.2 Ghidra: DAT_004944f5 makes exception-backend
        // generated names externally visible. Patch only a disposable compiler
        // copy so the exact CH/ECT wrapper products can be read from OMF.
        const BACKEND_SYMBOL_FLAG_OFFSET: u64 = 0x938f5;
        let patched = directory.join("bcc32-pass16-force-symbol.exe");
        fs::copy(&compiler, &patched).unwrap();
        let mut file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&patched)
            .unwrap();
        file.seek(SeekFrom::Start(BACKEND_SYMBOL_FLAG_OFFSET))
            .unwrap();
        let mut original = [0u8; 1];
        file.read_exact(&mut original).unwrap();
        assert_eq!(original, [0], "unexpected BCC32 5.2 backend flag byte");
        file.seek(SeekFrom::Start(BACKEND_SYMBOL_FLAG_OFFSET))
            .unwrap();
        file.write_all(&[1]).unwrap();
        compiler = patched;
    }
    let mut command =
        Command::new(std::env::var_os("BORLAND_WINE").unwrap_or_else(|| "wine".into()));
    command
        .env("WINEDEBUG", "-all")
        .current_dir(directory)
        .arg(compiler)
        .arg("-c");
    match source {
        "bcc32_pass6_linker_uoff_probe.cpp" => {
            command.args(["-RT", "-v", "-u-"]);
        }
        "bcc32_pass4_rtti_off_probe.cpp" => {
            command.args(["-RT-", "-v"]);
        }
        "bcc32_pass3_probe.cpp"
        | "bcc32_pass4_parser_probe.cpp"
        | "bcc32_pass16_exception_wrapper_probe.cpp" => {
            command.args(["-RT", "-v", "-i250"]);
        }
        _ => {
            command.args(["-RT", "-v"]);
        }
    }
    let status = command
        .arg(source)
        .status()
        .unwrap_or_else(|error| panic!("failed to run Wine/BCC32 for {source}: {error}"));
    assert!(status.success(), "BCC32 failed for {source}");
    let object = directory.join(source).with_extension("obj");
    let output = Command::new(env!("CARGO_BIN_EXE_dump_omf"))
        .arg(object)
        .output()
        .expect("run dump_omf");
    assert!(output.status.success(), "dump_omf failed for {source}");
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter_map(|line| line.splitn(3, '\t').nth(2))
        .map(str::to_owned)
        .collect()
}

fn generated_depth_source(source: &str) -> Option<String> {
    let (levels, template, function, repeated_parameter) = match source {
        "bcc32_pass8_deep_typedef_probe.cpp" => (600, false, "deep_typedef_600", false),
        "bcc32_pass8_saturation_typedef_probe.cpp" => {
            (8_200, false, "saturation_typedef_8200", false)
        }
        "bcc32_pass8_deep_template_probe.cpp" => (140, true, "deep_template_140", false),
        "bcc32_pass10_saturation_repeat_probe.cpp" => {
            (8_200, false, "saturation_repeat_8200", true)
        }
        _ => return None,
    };
    let mut source_text = String::new();
    if template {
        source_text.push_str("template<class T> struct Wrap {};\n");
    }
    source_text.push_str("typedef int T0;\n");
    for level in 1..=levels {
        if template {
            writeln!(source_text, "typedef Wrap<T{}> T{};", level - 1, level).unwrap();
        } else {
            writeln!(source_text, "typedef T{} *T{};", level - 1, level).unwrap();
        }
    }
    if repeated_parameter {
        writeln!(source_text, "void {function}(T{levels}, T{levels}) {{}}").unwrap();
    } else {
        writeln!(source_text, "void {function}(T{levels}) {{}}").unwrap();
    }
    Some(source_text)
}

fn patch_exact(file: &mut fs::File, offset: u64, original: &[u8], replacement: &[u8]) {
    assert_eq!(original.len(), replacement.len());
    file.seek(SeekFrom::Start(offset)).unwrap();
    let mut actual = vec![0; original.len()];
    file.read_exact(&mut actual).unwrap();
    assert_eq!(actual, original, "unexpected BCC32 5.2 instruction bytes");
    file.seek(SeekFrom::Start(offset)).unwrap();
    file.write_all(replacement).unwrap();
}

fn assert_file_bytes(path: &Path, offset: u64, expected: &[u8]) {
    let mut file = fs::File::open(path).unwrap();
    file.seek(SeekFrom::Start(offset)).unwrap();
    let mut actual = vec![0; expected.len()];
    file.read_exact(&mut actual).unwrap();
    assert_eq!(
        actual, expected,
        "unexpected BCC32 5.2 bytes at {offset:#x}"
    );
}

#[allow(clippy::too_many_lines)] // One linear matrix keeps each debugger proof beside its assertion.
fn prove_winedbg_internal_token_products(directory: &Path) {
    let compiler = compiler().expect("checked before compiling");
    // CODE 0x00401000 maps to file offset 0xe00; DATA 0x0048a000 maps
    // to 0x89400. Guard both the descriptor entry and the @$xp$ literal before
    // using addresses recovered from the cleaned Ghidra database.
    assert_file_bytes(&compiler, 0x72028, &[0x53, 0x56, 0x8b, 0xf2, 0x8b, 0xd8]);
    assert_file_bytes(&compiler, 0x91533, b"@$xp$\0");
    // createExceptionHelperIdentifier 0x00443b7c; this guard makes the live
    // debugger addresses below specific to the cleaned BCC32 5.2 binary.
    assert_file_bytes(
        &compiler,
        0x4397c,
        &[0x53, 0x56, 0x57, 0x8b, 0xf0, 0xbb, 0x5c, 0xd4, 0x4d, 0x00],
    );

    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    fs::copy(
        manifest.join("tests/bcc32_internal_descriptor_carrier.cpp"),
        directory.join("bcc32_internal_descriptor_carrier.cpp"),
    )
    .unwrap();
    let cases = [
        ("descriptor_unknown.cmd", "@$xt$?"),
        ("descriptor_ur.cmd", "@$xt$ur"),
        ("descriptor_n.cmd", "@$xt$ni"),
        ("descriptor_m.cmd", "@$xt$mi"),
        ("descriptor_up.cmd", "@$xt$upi"),
        ("descriptor_um.cmd", "@$xt$umi"),
        // Execute the same unmodified BCC32 producer with const+volatile bits
        // set on the kind-0x14 node. Unlike kinds 0x11/0x13, case 0x14 ignores
        // those low bits and still emits no direct x/w bytes.
        ("descriptor_up_cv_bits_ignored.cmd", "@$xt$upi"),
        ("descriptor_um_cv_bits_ignored.cmd", "@$xt$umi"),
        ("descriptor_empty_type.cmd", "@$xt$0"),
        ("descriptor_kind1a_bool.cmd", "@$xt$4bool"),
        ("descriptor_xp.cmd", "@$xp$i"),
    ];
    for (command_file, expected) in cases {
        let output =
            Command::new(std::env::var_os("BORLAND_WINEDBG").unwrap_or_else(|| "winedbg".into()))
                .env("WINEDEBUG", "-all")
                .current_dir(directory)
                .args(["--file"])
                .arg(manifest.join("tests/winedbg").join(command_file))
                .arg(&compiler)
                .args(["-c", "-RT", "-v", "bcc32_internal_descriptor_carrier.cpp"])
                .output()
                .unwrap_or_else(|error| panic!("failed to run WineDbg {command_file}: {error}"));
        assert!(output.status.success(), "WineDbg failed for {command_file}");
        let observed = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            observed.lines().any(|line| line.trim() == expected),
            "WineDbg/BCC32 did not emit {expected}:\n{observed}"
        );
        let parsed = borlandunmangler::parse(expected).unwrap();
        let json = serde_json::to_string(&parsed).unwrap();
        let decoded: borlandunmangler::BorlandSymbol = serde_json::from_str(&json).unwrap();
        assert_eq!(borlandunmangler::encode(&decoded).unwrap(), expected);
    }

    fs::copy(
        manifest.join("tests/bcc32_closure_probe.cpp"),
        directory.join("bcc32_closure_probe.cpp"),
    )
    .unwrap();
    let output =
        Command::new(std::env::var_os("BORLAND_WINEDBG").unwrap_or_else(|| "winedbg".into()))
            .env("WINEDEBUG", "-all")
            .current_dir(directory)
            .args(["--file"])
            .arg(manifest.join("tests/winedbg/closure_yf.cmd"))
            .arg(&compiler)
            .args(["-c", "-RT", "-v", "bcc32_closure_probe.cpp"])
            .output()
            .expect("run WineDbg far-closure proof");
    assert!(output.status.success());
    let observed = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let expected = "@takes_closure$qyfpqqri$v";
    assert!(
        observed.lines().any(|line| line.trim() == expected),
        "WineDbg/BCC32 did not emit {expected}:\n{observed}"
    );
    let parsed = borlandunmangler::parse(expected).unwrap();
    let json = serde_json::to_string(&parsed).unwrap();
    let decoded: borlandunmangler::BorlandSymbol = serde_json::from_str(&json).unwrap();
    assert_eq!(borlandunmangler::encode(&decoded).unwrap(), expected);

    fs::copy(
        manifest.join("tests/bcc32_pass16_exception_wrapper_probe.cpp"),
        directory.join("bcc32_pass16_exception_wrapper_probe.cpp"),
    )
    .unwrap();
    let output =
        Command::new(std::env::var_os("BORLAND_WINEDBG").unwrap_or_else(|| "winedbg".into()))
            .env("WINEDEBUG", "-all")
            .current_dir(directory)
            .args(["--file"])
            .arg(manifest.join("tests/winedbg/raw_exception_helper.cmd"))
            .arg(&compiler)
            .args([
                "-c",
                "-RT",
                "-v",
                "-i250",
                "bcc32_pass16_exception_wrapper_probe.cpp",
            ])
            .output()
            .expect("run WineDbg raw exception-helper proof");
    assert!(output.status.success());
    let observed = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    for (expected, expected_tag, expected_serial) in [
        (
            "_$FLA$pass16_exception_wrapper_probe",
            borlandunmangler::ExceptionHelperTag::Fl,
            0,
        ),
        (
            "_$CHZ$pass16_exception_wrapper_probe",
            borlandunmangler::ExceptionHelperTag::Ch,
            25,
        ),
        (
            "_$CatchAB$pass16_exception_wrapper_probe",
            borlandunmangler::ExceptionHelperTag::Catch,
            26,
        ),
        (
            "_$DCZZZZZZ$pass16_exception_wrapper_probe",
            borlandunmangler::ExceptionHelperTag::Dc,
            308_915_775,
        ),
        (
            "_$TLAAAAAAB$pass16_exception_wrapper_probe",
            borlandunmangler::ExceptionHelperTag::Tl,
            308_915_776,
        ),
        (
            "_$ECTVXLRMXN$pass16_exception_wrapper_probe",
            borlandunmangler::ExceptionHelperTag::Ect,
            u32::MAX,
        ),
    ] {
        assert!(
            observed.lines().any(|line| line.trim() == expected),
            "WineDbg/BCC32 did not emit {expected}:\n{observed}"
        );
        let parsed = borlandunmangler::parse(expected).unwrap();
        assert!(matches!(
            &parsed,
            borlandunmangler::BorlandSymbol::RawExceptionHelperIdentifier {
                tag,
                serial,
                identifier,
                provenance: borlandunmangler::RawExceptionHelperProvenance::CompilerShape,
            } if *tag == expected_tag
                && *serial == expected_serial
                && identifier == "pass16_exception_wrapper_probe"
        ));
        let json = serde_json::to_string(&parsed).unwrap();
        let decoded: borlandunmangler::BorlandSymbol = serde_json::from_str(&json).unwrap();
        assert_eq!(borlandunmangler::encode(&decoded).unwrap(), expected);
    }

    fs::copy(
        manifest.join("tests/bcc32_pass4_rtti_off_probe.cpp"),
        directory.join("bcc32_pass4_rtti_off_probe.cpp"),
    )
    .unwrap();
    let output =
        Command::new(std::env::var_os("BORLAND_WINEDBG").unwrap_or_else(|| "winedbg".into()))
            .env("WINEDEBUG", "-all")
            .current_dir(directory)
            .args(["--file"])
            .arg(manifest.join("tests/winedbg/virtual_table_vsf.cmd"))
            .arg(&compiler)
            .args(["-c", "-RT-", "-v", "bcc32_pass4_rtti_off_probe.cpp"])
            .output()
            .expect("run WineDbg far-vtable proof");
    assert!(output.status.success());
    let observed = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let expected = "@Derived@$vsf";
    assert!(
        observed.lines().any(|line| line.trim() == expected),
        "WineDbg/BCC32 did not emit {expected}:\n{observed}"
    );
    let parsed = borlandunmangler::parse(expected).unwrap();
    let json = serde_json::to_string(&parsed).unwrap();
    let decoded: borlandunmangler::BorlandSymbol = serde_json::from_str(&json).unwrap();
    assert_eq!(borlandunmangler::encode(&decoded).unwrap(), expected);

    let output =
        Command::new(std::env::var_os("BORLAND_WINEDBG").unwrap_or_else(|| "winedbg".into()))
            .env("WINEDEBUG", "-all")
            .current_dir(directory)
            .args(["--file"])
            .arg(manifest.join("tests/winedbg/virtual_thunk_vc.cmd"))
            .arg(&compiler)
            .args(["-c", "-RT", "-v", "bcc32_internal_descriptor_carrier.cpp"])
            .output()
            .expect("run WineDbg virtual-thunk proof");
    assert!(output.status.success());
    let observed = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    for version in ['1', '2'] {
        for dispatch in ['B', 'C', 'D', 'E', 'F'] {
            let expected = format!("@$vc{version}${dispatch}0$105$0$");
            assert!(
                observed.lines().any(|line| line.trim() == expected),
                "WineDbg/BCC32 did not emit {expected}:\n{observed}"
            );
            let parsed = borlandunmangler::parse(&expected).unwrap();
            let json = serde_json::to_string(&parsed).unwrap();
            let decoded: borlandunmangler::BorlandSymbol = serde_json::from_str(&json).unwrap();
            assert_eq!(borlandunmangler::encode(&decoded).unwrap(), expected);
        }
    }

    let output =
        Command::new(std::env::var_os("BORLAND_WINEDBG").unwrap_or_else(|| "winedbg".into()))
            .env("WINEDEBUG", "-all")
            .current_dir(directory)
            .args(["--file"])
            .arg(manifest.join("tests/winedbg/unsupported_template_value.cmd"))
            .arg(&compiler)
            .args(["-c", "-RT", "-v", "-i250", "bcc32_pass4_parser_probe.cpp"])
            .output()
            .expect("run WineDbg unsupported template-value proof");
    assert!(output.status.success());
    let observed = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let expected = "@%CanonicalInt$%@value";
    assert!(
        observed.lines().any(|line| line.trim() == expected),
        "WineDbg/BCC32 did not emit {expected}:\n{observed}"
    );
    let parsed = borlandunmangler::parse(expected).unwrap();
    let json = serde_json::to_string(&parsed).unwrap();
    let decoded: borlandunmangler::BorlandSymbol = serde_json::from_str(&json).unwrap();
    assert_eq!(borlandunmangler::encode(&decoded).unwrap(), expected);

    fs::copy(
        manifest.join("tests/bcc32_pass16_exception_wrapper_probe.cpp"),
        directory.join("bcc32_pass16_exception_wrapper_probe.cpp"),
    )
    .unwrap();
    let output =
        Command::new(std::env::var_os("BORLAND_WINEDBG").unwrap_or_else(|| "winedbg".into()))
            .env("WINEDEBUG", "-all")
            .current_dir(directory)
            .args(["--file"])
            .arg(manifest.join("tests/winedbg/empty_prefix_wrapper.cmd"))
            .arg(&compiler)
            .args([
                "-c",
                "-RT",
                "-v",
                "-i250",
                "bcc32_pass16_exception_wrapper_probe.cpp",
            ])
            .output()
            .expect("run WineDbg empty-prefix wrapper proof");
    assert!(output.status.success());
    let observed = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let expected = "@@pass16_exception_wrapper_probe$qi";
    assert!(
        observed.lines().any(|line| line.trim() == expected),
        "WineDbg/BCC32 did not emit {expected}:\n{observed}"
    );
    let parsed = borlandunmangler::parse(expected).unwrap();
    let json = serde_json::to_string(&parsed).unwrap();
    let decoded: borlandunmangler::BorlandSymbol = serde_json::from_str(&json).unwrap();
    assert_eq!(borlandunmangler::encode(&decoded).unwrap(), expected);

    let output =
        Command::new(std::env::var_os("BORLAND_WINEDBG").unwrap_or_else(|| "winedbg".into()))
            .env("WINEDEBUG", "-all")
            .current_dir(directory)
            .args(["--file"])
            .arg(manifest.join("tests/winedbg/current_function_serial.cmd"))
            .arg(&compiler)
            .args(["-c", "-RT", "-v", "bcc32_internal_descriptor_carrier.cpp"])
            .output()
            .expect("run WineDbg current-function serial proof");
    assert!(output.status.success());
    let observed = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let expected = "42serial";
    assert!(
        observed.lines().any(|line| line.trim() == expected),
        "WineDbg/BCC32 did not emit {expected}:\n{observed}"
    );
    let structured = borlandunmangler::BorlandSymbol::CurrentFunctionSerialLinkerName {
        serial: 42,
        linker_name: Box::new(borlandunmangler::BorlandSymbol::LegacyLinkerName {
            identifier: "serial".to_owned(),
            prefix: borlandunmangler::LegacyLinkerPrefix::None,
            case: borlandunmangler::LegacyLinkerCase::Preserve,
            parameter_slots: None,
            provenance: borlandunmangler::LinkerNameProvenance::Bcc32LegacyEmitter,
        }),
        provenance: borlandunmangler::LinkerNameProvenance::Bcc32CurrentFunctionMetadata,
    };
    let json = serde_json::to_string(&structured).unwrap();
    let decoded: borlandunmangler::BorlandSymbol = serde_json::from_str(&json).unwrap();
    assert_eq!(borlandunmangler::encode(&decoded).unwrap(), expected);
}

fn prove_internal_ur_descriptor_qualifiers(directory: &Path) {
    // Cleaned Ghidra proof:
    // - mangleEmitType 0x00471580 maps primitive-table kind 0x12 to `ur`;
    // - mangleEncodeTypedDescriptor 0x00472228 emits EDX qualifier bits 1/2
    //   as x/w before calling the type emitter.
    // A legal source cannot create internal kind 0x12, so each disposable
    // compiler copy changes only the descriptor shim: preserve the incoming
    // type pointer, force ESI to one qualifier mask, temporarily replace the
    // pointed-to node's kind with 0x12 around the unmodified emitter call, and
    // restore it before compilation continues.
    const ENTRY_OFFSET: u64 = 0x7202a;
    const KIND_OFFSET: u64 = 0x7206d;
    const ENTRY_ORIGINAL: &[u8] = &[0x8b, 0xf2, 0x8b, 0xd8];
    const KIND_ORIGINAL: &[u8] = &[
        0x66, 0x83, 0x3b, 0x17, 0x75, 0x10, 0x83, 0x7b, 0x44, 0x00, 0x74, 0x0a, 0x8b, 0x43, 0x10,
        0xe8, 0x33, 0xf0, 0xff, 0xff, 0xeb, 0x07,
    ];
    const FORCE_KIND_12: &[u8] = &[
        0x66, 0x8b, 0x03, 0x50, 0x66, 0xc7, 0x03, 0x12, 0x00, 0x8b, 0xc3, 0xe8, 0x03, 0xf3, 0xff,
        0xff, 0x58, 0x66, 0x89, 0x03, 0xeb, 0x07,
    ];

    let compiler = compiler().expect("checked before compiling");
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    for (mask, suffix) in [(1u8, "xur"), (2, "wur"), (3, "xwur")] {
        let case_directory = directory.join(format!("pass23-ur-{mask}"));
        fs::create_dir_all(&case_directory).unwrap();
        fs::copy(
            manifest.join("tests/bcc32_pass23_internal_ur_probe.cpp"),
            case_directory.join("bcc32_pass23_internal_ur_probe.cpp"),
        )
        .unwrap();
        let patched = case_directory.join("bcc32-pass23-internal-ur.exe");
        fs::copy(&compiler, &patched).unwrap();
        let mut file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&patched)
            .unwrap();
        patch_exact(
            &mut file,
            ENTRY_OFFSET,
            ENTRY_ORIGINAL,
            &[0x6a, mask, 0x5e, 0x93],
        );
        patch_exact(&mut file, KIND_OFFSET, KIND_ORIGINAL, FORCE_KIND_12);
        drop(file);

        let status =
            Command::new(std::env::var_os("BORLAND_WINE").unwrap_or_else(|| "wine".into()))
                .env("WINEDEBUG", "-all")
                .current_dir(&case_directory)
                .arg(&patched)
                .args(["-c", "-RT", "-v", "bcc32_pass23_internal_ur_probe.cpp"])
                .status()
                .unwrap();
        assert!(
            status.success(),
            "patched BCC32 failed for qualifier {mask}"
        );

        let output = Command::new(env!("CARGO_BIN_EXE_dump_omf"))
            .arg(case_directory.join("bcc32_pass23_internal_ur_probe.obj"))
            .output()
            .unwrap();
        assert!(output.status.success());
        let symbols = String::from_utf8(output.stdout).unwrap();
        let expected = format!("\t@$xt${suffix}");
        assert!(
            symbols.lines().any(|line| line.ends_with(&expected)),
            "patched BCC32 did not emit @$xt${suffix}:\n{symbols}"
        );
        let parsed = borlandunmangler::parse(&format!("@$xt${suffix}")).unwrap();
        let json = serde_json::to_string(&parsed).unwrap();
        let decoded: borlandunmangler::BorlandSymbol = serde_json::from_str(&json).unwrap();
        assert_eq!(
            borlandunmangler::encode(&decoded).unwrap(),
            format!("@$xt${suffix}")
        );
    }
}

#[test]
fn bcc32_source_generates_the_checked_token_spellings() {
    let Some(_) = compiler() else {
        eprintln!("skipping live BCC32 proof: set BORLAND_BCC32 to enable it");
        return;
    };
    let mut expected = BTreeMap::<String, Vec<String>>::new();
    for line in include_str!("bcc32_token_expectations.txt").lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (source, symbol) = line.split_once('\t').expect("source<TAB>symbol");
        expected
            .entry(source.to_owned())
            .or_default()
            .push(symbol.to_owned());
    }
    let directory = std::env::temp_dir().join(format!(
        "borlandunmangler-bcc32-source-proof-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir_all(&directory).unwrap();
    for (source, symbols) in expected {
        let extracted = compile_and_extract(&source, &directory);
        for symbol in &symbols {
            assert!(
                extracted.contains(symbol),
                "{source} did not generate {symbol}"
            );
        }
        for symbol in extracted {
            let ast = borlandunmangler::parse_bcc32_object_symbol(&symbol)
                .unwrap_or_else(|error| panic!("{symbol}: {error}"));
            let json = serde_json::to_string(&ast).unwrap();
            let decoded: borlandunmangler::BorlandSymbol = serde_json::from_str(&json).unwrap();
            match borlandunmangler::encode(&decoded) {
                Ok(encoded) if encoded == symbol => {}
                Ok(_) if symbol.starts_with("@$vc") && symbol.contains('N') => {
                    assert_eq!(borlandunmangler::reemit_lossless(&decoded).unwrap(), symbol);
                }
                Ok(encoded) => assert_eq!(encoded, symbol),
                Err(error)
                    if matches!(
                        error.message.as_str(),
                        "shortened symbol lost its semantic tail"
                            | "frontend-truncated symbol lost its semantic tail"
                    ) =>
                {
                    assert_eq!(borlandunmangler::reemit_lossless(&decoded).unwrap(), symbol);
                }
                Err(error) => panic!("{source}: {symbol}: {error}"),
            }
        }
    }
    prove_internal_ur_descriptor_qualifiers(&directory);
    prove_winedbg_internal_token_products(&directory);
    fs::remove_dir_all(directory).unwrap();
}
