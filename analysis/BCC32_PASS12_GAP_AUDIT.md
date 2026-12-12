# BCC32 pass-12 cleaned-Ghidra convergence audit

Date: 2026-07-15

## Evidence base

- Cleaned persistent BCC32 5.2 program:
  `analysis/bcc32-ghidra/project.gpr` / `bcc32.exe`.
- Reproducible cleaned export: `/tmp/bcc32_cleaned_db_export_20260714_v18`.
  It contains 79 recovered functions and reports zero model, automatic-local,
  and automatic-global audit gaps.
- Independent audit reports:
  `/tmp/pass12_equivalence_report.md`,
  `/tmp/pass12_producers_linker_report.md`, and
  `/tmp/pass12_parser_omf_report.md`.
- Direct producer evidence comes from BCC32 5.2 object files and TLIB 4.00
  archives. TIS OMF 1.1 is used for container semantics that BCC32 does not
  necessarily choose to emit in a small controlled source file.

## Confirmed gaps and Ghidra grounding

`compilerTypesEquivalent` at `0x0043dbc8`,
`compilerFunctionAllowsPrototypeMismatch` at `0x0043db94`, and
`compilerFunctionShapesEquivalent` at `0x0043e340` proved five hidden
type-identity distinctions missing from the Rust model: the three-way function
prototype-bit branch, the complete member-pointer qualifier byte, a closure's
ignored metadata parameter, named kind `0x17` versus related kind `0x18`, and
kind `0x1c` same-producer identity. Schema 14 represents these as producer-only
identity. Parsed bytes remain unknown and the fields never emit bytes.

`mangleEmitIdentifier` at `0x00471164`, `mangleEncodeSymbol` at `0x00471f90`,
`shouldUseEncodedLinkerName` at `0x0044f398`, and
`mangleBuildLinkerName` at `0x004720f8` proved that raw identifier spelling,
identifier sentinel kind, semantic AST, and builder input domain must describe
one compiler symbol. The implementation now has a compiler-slot category,
rejects contradictory or upstream-only inputs, and represents a terminal
template sentinel as `SymbolName::Template` rather than opaque delimiter bytes.

The strict OMF audit found that B5 LEXTDEF is legal, logical-name index zero
means unknown/not specified, standalone objects contain one completed module,
and Borland libraries require a complete LIBHDR/module/LIBEND/dictionary
envelope with null page padding. These rules are normative TIS container
semantics; the compiler-facing name byte sink remains grounded at
`emitLengthPrefixedLinkerName` `0x0044f460` and its wrappers
`0x0044f594`/`0x0044f5a0`.

## Producer PoCs

- `tests/bcc32_pass12_equivalence_probe.cpp` is compiled by the live conformance
  test and checks the source-reachable equality spellings. A separate direct
  probe showed ordinary `()` and `(void)` normalize rather than exposing the
  hidden prototype-mismatch policy.
- Rebuilding the RTTI-off vtable probe produces `@%Holder$ti%@`, `@Derived@`,
  `@Derived@$vsn`, and `@Base@`, confirming empty compiler identifiers.
- Fresh `/tmp/pass12_bcc32.lib`, built by BCC32 and TLIB `/P32`, has a legal
  32-byte page, one terminal F1 ending at its 512-aligned dictionary, and
  extracts the expected external/public names.
- BCC32 did not select B5 LEXTDEF in the controlled source. B5 acceptance is
  instead proven by the TIS definition plus checksum-valid adversarial OMF;
  no unsupported compiler-production claim is made.

## Implementation and regression coverage

- Internal equality: `tests/pass12_internal_type_identity.rs`.
- Linker/symbol identity: `tests/pass12_linker_symbol_identity.rs`.
- OMF record and envelope behavior: `tests/omf_records.rs`.
- JSON schema and terminal-template round trips are documented in
  `JSON_OUTPUT.md`. Semantic encoding never consults retained original bytes;
  `original_encoding` is absent and rejected as an unknown field.

Post-fix focused results are 5/5 internal identity, 5/5 linker identity, and
10/10 OMF tests. Real `rbCore.lib` still yields 1,362 names. The direct corpus
builder processes 1,117 Tribes paths (969 unique files), accepts all 1,115 OMF
inputs, rejects only the same two non-OMF GL libraries, and retains 89,159
unique decorated names.

