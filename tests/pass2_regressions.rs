#[cfg(feature = "c-declarator")]
use std::io::Write;

use borlandunmangler::{
    CallingConvention, ScopeClassification, ScopeEvidence, SymbolEntity, encode, function_summary,
    parse, render, structured_output,
};

#[test]
fn compiler_built_nested_template_behind_pointer_round_trips() {
    let mangled = "@%Outer$tp14%Inner$t4NS@X%%@value";
    let ast = parse(mangled).unwrap();
    assert_eq!(encode(&ast).unwrap(), mangled);
    let json = serde_json::to_string(&ast).unwrap();
    let decoded = serde_json::from_str(&json).unwrap();
    assert_eq!(encode(&decoded).unwrap(), mangled);
}

#[test]
fn summaries_and_rendering_preserve_compiler_discriminators() {
    let ast = parse("@%TBitFlags$ti%@0Clear$qi").unwrap();
    let summary = function_summary(&ast).unwrap();
    assert_eq!(summary.name_discriminator.as_deref(), Some("0"));
    assert!(summary.local_scope_discriminators.is_empty());
    assert_eq!(summary.function_name, "Clear[borland#0]");
    assert!(summary.qualified_name.ends_with("::Clear[borland#0]"));
    assert!(render(&ast).contains("Clear[borland#0](int)"));

    let local = parse("@0@Callable@$bfnc$qv@Local@$bdtr$qv").unwrap();
    let summary = function_summary(&local).unwrap();
    assert_eq!(summary.function_name, "~Local");
    assert_eq!(summary.local_scope_discriminators, ["0"]);
    assert_eq!(
        summary.qualified_name,
        "Callable::operator ()()::Local[borland#0]::~Local"
    );
    assert_eq!(summary.scope[0].classification, ScopeClassification::Class);
    assert_eq!(summary.scope[0].evidence, ScopeEvidence::LocalTypeEncoding);
    assert_eq!(
        render(&local),
        "Callable::operator ()()::Local[borland#0]::~Local()"
    );
}

#[cfg(feature = "c-declarator")]
#[test]
fn portable_c_primitives_compile_without_headers_and_identifiers_are_not_reserved() {
    let ast = parse("@primitives$qczcucsusiuiluljujfdgb4bool").unwrap();
    let declarator = borlandunmangler::c_declarator(&ast).unwrap();
    let prototype = format!("void {};", declarator.text);
    assert!(!prototype.contains("wchar_t"));
    assert!(!prototype.contains("int64_t"));
    assert!(!prototype.contains("unsigned int64_t"));
    compile_c(&prototype);

    for mangled in ["@__CreateEasyWin$qv", "@_ReservedUpper$qv"] {
        let identifier = borlandunmangler::c_declarator(&parse(mangled).unwrap())
            .unwrap()
            .identifier;
        assert!(!identifier.starts_with("__"), "{identifier}");
        assert!(
            !identifier
                .as_bytes()
                .get(0..2)
                .is_some_and(|prefix| prefix[0] == b'_' && prefix[1].is_ascii_uppercase()),
            "{identifier}"
        );
        assert!(identifier.starts_with("borland"), "{identifier}");
    }
}

#[test]
fn virtual_thunk_has_semantic_convention_and_adjustment_fields() {
    let mangled = "@$vc2$FFFF6$5$FFFF$";
    let ast = parse(mangled).unwrap();
    let borlandunmangler::BorlandSymbol::Decorated(symbol) = &ast else {
        unreachable!()
    };
    let SymbolEntity::VirtualThunk {
        format_version,
        calling_convention,
        owner_adjustment,
        symbol_adjustment,
        parameter_adjustment,
    } = symbol.entity
    else {
        unreachable!()
    };
    assert_eq!(format_version, 2);
    assert_eq!(calling_convention, CallingConvention::Stdcall);
    assert_eq!(owner_adjustment, 0xfff6);
    assert_eq!(symbol_adjustment, 5);
    assert_eq!(parameter_adjustment, 0xffff);
    assert_eq!(encode(&ast).unwrap(), mangled);
    assert!(parse("@$vc1$G0$0$0$").is_err());
}

#[test]
fn structured_schema_is_bumped_for_removed_function_definitions() {
    assert_eq!(
        structured_output(&parse("@run$qv").unwrap()).schema_version,
        19
    );
}

#[cfg(feature = "c-declarator")]
fn compile_c(definition: &str) {
    let mut compiler = std::process::Command::new("cc")
        .args(["-std=c11", "-fsyntax-only", "-x", "c", "-"])
        .stdin(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("a C compiler is required for generated-declarator regression tests");
    compiler
        .stdin
        .take()
        .unwrap()
        .write_all(definition.as_bytes())
        .unwrap();
    let output = compiler.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "generated C failed to compile:\n{definition}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
