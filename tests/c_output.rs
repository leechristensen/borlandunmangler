#![cfg(feature = "c-declarator")]

use std::io::Write;

use borlandunmangler::{
    ImplicitThis, ReturnTypeSummary, ScopeClassification, ScopeEvidence, c_declarator,
    function_summary, parse, structured_output,
};

#[test]
fn default_output_does_not_invent_return_type() {
    let ast = parse("@outer@Base@run$qie").unwrap();
    let output = structured_output(&ast);
    assert_eq!(output.schema_version, 19);
    assert_eq!(output.rendered, "outer::Base::run(int,...)");
    assert_eq!(output.ast, ast);

    let function = output.function.unwrap();
    assert_eq!(function.function_name, "run");
    assert_eq!(function.qualified_name, "outer::Base::run");
    assert_eq!(function.explicit_parameter_count, 1);
    assert!(function.is_variadic);
    assert_eq!(function.implicit_this, ImplicitThis::Unknown);
    assert_eq!(function.return_type, ReturnTypeSummary::NotEncoded);
    assert_eq!(function.scope.len(), 2);
    assert!(
        function
            .scope
            .iter()
            .all(|scope| scope.classification == ScopeClassification::Unknown)
    );

    let declarator = output.c_declarator.unwrap();
    assert!(declarator.identifier.starts_with("outer_Base_run_"));
    assert_eq!(
        declarator.text,
        format!("{}(int param_1, ...)", declarator.identifier)
    );
    assert_eq!(function_summary(&ast).unwrap(), function);
}

#[test]
fn classifies_only_proven_class_scopes() {
    let constructor = function_summary(&parse("@outer@Base@$bctr$qv").unwrap()).unwrap();
    assert_eq!(constructor.implicit_this, ImplicitThis::Present);
    assert_eq!(
        constructor.scope.last().unwrap().classification,
        ScopeClassification::Class
    );
    assert_eq!(
        constructor.scope.last().unwrap().evidence,
        ScopeEvidence::ConstructorEncoding
    );

    let global = function_summary(&parse("@run$qv").unwrap()).unwrap();
    assert_eq!(global.implicit_this, ImplicitThis::Absent);
}

#[test]
fn renders_name_aware_complex_declarators() {
    let ast = parse("@outer@takes_function$qpqd$iM10outer@Basei").unwrap();
    let declarator = c_declarator(&ast).unwrap();
    assert!(declarator.text.contains("int (*param_1)(double param_1)"));
    assert!(declarator.text.contains("void *param_2"));
    assert!(
        declarator
            .lowerings
            .iter()
            .any(|note| note.contains("member pointer"))
    );
}

#[test]
fn renders_pointer_to_array_precedence_and_unique_special_names() {
    let arrays = parse("@takes_arrays$qpa3$a4$ira3$a4$i").unwrap();
    let declarator = c_declarator(&arrays).unwrap();
    assert!(declarator.text.contains("int (*param_1)[3][4]"));
    assert!(declarator.text.contains("int (*param_2)[3][4]"));
    assert!(
        declarator
            .lowerings
            .iter()
            .any(|note| note.contains("reference lowered"))
    );

    let constructor = c_declarator(&parse("@C@$bctr$qv").unwrap()).unwrap();
    let destructor = c_declarator(&parse("@C@$bdtr$qv").unwrap()).unwrap();
    assert_ne!(constructor.identifier, destructor.identifier);
}

#[test]
fn named_type_behind_a_pointer_or_reference_is_one_level_of_void() {
    for (mangled, parameter) in [
        ("@f$qqr7Point3F", "void *param_1"),
        ("@f$qqrp7Point3F", "void *param_1"),
        ("@f$qqrr7Point3F", "void *param_1"),
        ("@f$qqrpx7Point3F", "const void *param_1"),
        ("@f$qqrrx7Point3F", "const void *param_1"),
        ("@f$qqrpw7Point3F", "volatile void *param_1"),
        ("@f$qqrxp7Point3F", "void * const param_1"),
        ("@f$qqrxpx7Point3F", "const void * const param_1"),
        ("@f$qqrpp7Point3F", "void **param_1"),
        ("@f$qqrppx7Point3F", "const void **param_1"),
        ("@f$qqrpxp7Point3F", "void * const *param_1"),
        ("@f$qqrrp7Point3F", "void **param_1"),
        ("@f$qqrpxi", "const int *param_1"),
    ] {
        let declarator = c_declarator(&parse(mangled).unwrap()).unwrap();
        assert_eq!(
            declarator.text,
            format!("{}({parameter})", declarator.identifier),
            "{mangled}"
        );
    }
    let reference = c_declarator(&parse("@f$qqrrx7Point3F").unwrap()).unwrap();
    assert!(
        reference
            .lowerings
            .iter()
            .any(|note| note == "C++ named type Point3F lowered to void pointer")
    );
}

#[test]
fn c_declarator_forms_a_valid_prototype_with_external_return_type() {
    let ast = parse("@outer@takes_function$qpqd$iM10outer@Basei").unwrap();
    let declarator = c_declarator(&ast).unwrap();
    let prototype = format!("int {};", declarator.text);
    assert!(prototype.starts_with("int outer_takes_function_"));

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
        .write_all(prototype.as_bytes())
        .unwrap();
    let output = compiler.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "generated C prototype failed to compile:\n{}\n{}",
        prototype,
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn omits_function_fields_for_non_functions() {
    let ast = parse("@outer@data").unwrap();
    let json = serde_json::to_value(structured_output(&ast)).unwrap();
    assert!(json.get("c_declarator").is_none());
    assert!(json.get("function").is_none());
}

#[test]
fn json_cli_contract_is_versioned_and_ast_compatibility_is_available() {
    let binary = env!("CARGO_BIN_EXE_borlandunmangler");
    let output = std::process::Command::new(binary)
        .args(["--json", "@outer@Base@run$qie"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["schema_version"], 19);
    assert_eq!(json["function"]["function_name"], "run");
    assert_eq!(json["function"]["explicit_parameter_count"], 1);
    assert_eq!(json["function"]["implicit_this"], "unknown");
    assert_eq!(json["function"]["return_type"]["status"], "not_encoded");
    assert!(json.get("c_function_definition").is_none());

    let output = std::process::Command::new(binary)
        .args(["--ast-json", "@outer@Base@run$qie"])
        .output()
        .unwrap();
    let ast: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(ast["kind"], "decorated");
    assert!(ast.get("schema_version").is_none());

    let removed = std::process::Command::new(binary)
        .args(["--c-return", "int", "@outer@Base@run$qie"])
        .output()
        .unwrap();
    assert!(!removed.status.success());
    assert!(String::from_utf8_lossy(&removed.stderr).contains("unknown option: --c-return"));
}
