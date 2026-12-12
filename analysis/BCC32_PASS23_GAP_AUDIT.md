# BCC32 pass-23 cleaned-Ghidra gap audit

Date: 2026-07-15

## Evidence

- Persistent cleaned program:
  `analysis/bcc32-ghidra/project.gpr` / `bcc32.exe`.
- Fresh decompilation:
  `/tmp/bcc32_cleaned_db_export_20260715_pass23`.
- Export result: 79/79 functions succeeded; `MODEL_AUDIT gaps=0` and
  `AUDIT auto_locals=0 auto_globals=0`.
- Independent reports:
  `/tmp/pass23_core_grammar_report.md`,
  `/tmp/pass23_linker_generated_report.md`, and
  `/tmp/pass23_ast_parser_report.md`.

## Confirmed gap and correction

The AST/parser audit found one parser/encoder closure gap: the semantic encoder
could emit CV-qualified internal terminal `ur`, but `Parser::parse_type`
recognized only bare `ur` before consuming `x`/`w` qualifiers.

Root verification caught and corrected the report's initial kind attribution.
A direct Ghidra memory dump of `g_primitiveTypeTokenTable` at `0x0049b6fc`
proves kind `0x12` points to `0x0049b7e7` / `ur`. The special
`mangleEmitType` `0x00471580` switch case `0x1a` instead uses
`g_primitiveTypeTokenStrings + 0x3c`, which is `4bool`. The gap is still
producer-proven:

- `mangleEncodeTypedDescriptor` `0x00472228` emits qualifier bits as `x`/`w`
  before calling the type emitter;
- type bindings in `mangleEmitTemplateArguments` `0x00471da0` do the same;
- function type kind `0x16` emits return CV before recursively emitting the
  return type.

## Fix and tests

`Parser::parse_type` now consumes canonical CV first, recognizes the complete
two-byte `ur` terminal, and preserves its qualifiers as structured
`Type::Qualified` state. `tests/pass23_qualified_internal_ur.rs` covers:

- type and published descriptors for `xur`, `wur`, and `xwur`;
- template type arguments;
- nested function return types;
- qualified `ur` beneath an indirection;
- AST -> JSON -> AST -> exact semantic bytes; and
- rejection of reversed or repeated qualifier orders.

## Live BCC32 proof

Legal BCC32 Win32 source does not construct internal kind `0x12`. The permanent
source-conformance test therefore uses a disposable copy of the exact BCC32 5.2
binary and the single-polymorphic-type source
`tests/bcc32_pass23_internal_ur_probe.cpp`:

1. source compilation naturally reaches `mangleEncodeTypedDescriptor`;
2. a version-checked patch forces descriptor qualifier mask 1, 2, or 3;
3. another version-checked patch saves the real type kind, temporarily writes
   `0x12` only around the unmodified `mangleEmitType` call, then restores it;
4. direct OMF extraction proves exact names `@$xt$xur`, `@$xt$wur`, and
   `@$xt$xwur`; and
5. each name passes parse, JSON round trip, and semantic re-encoding.

The live Wine/BCC32 test passes for all three masks. No `original_encoding` or
raw-spelling fallback is involved.

## Disposition

- Confirmed pass-23 gaps: 1.
- Fixed and regression-tested: 1.
- Remaining pass-23 gaps: 0.
- Core grammar and linker/generated-name agents found no additional confirmed
  variance after the corrected kind mapping.

Three independent post-fix convergence reports then re-audited the corrected
tree and found zero further gaps:

- `/tmp/pass23_postfix_core_report.md`;
- `/tmp/pass23_postfix_linker_report.md`; and
- `/tmp/pass23_postfix_ast_report.md`.

Final validation passes `cargo fmt -- --check`, strict all-target Clippy,
`cargo test --all-targets`, live BCC32/Wine descriptor instrumentation, all 33
OMF regressions, and the 89,159-name corpus.
