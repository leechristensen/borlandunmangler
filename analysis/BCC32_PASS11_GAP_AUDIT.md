# BCC32 pass-11 gap audit

Date: 2026-07-15

Pass 11 re-audited the current Rust implementation against the persistent
cleaned BCC32 5.2 Ghidra program and export
`/tmp/bcc32_cleaned_db_export_20260714_v18` (79 functions,
`MODEL_AUDIT gaps=0`, `AUDIT auto_locals=0`, `AUDIT auto_globals=0`). Detailed
independent reports are retained at:

- `/tmp/pass11_recursive_template_report.md`
- `/tmp/pass11_parser_linker_report.md`

## Corrected gaps

- All hidden branches of `compilerTypesEquivalent` (`0x0043dbc8`) and
  `compilerFunctionShapesEquivalent` (`0x0043e340`) now have conservative
  known/unknown AST identity: function masks, pointer qualifier bits,
  declaration identity, kind-`0x17`/`0x18` zero-token identity, and internal
  kind `0x1c`. Parsed bytes never claim hidden equality.
- The recursive kinds selected by table `0x0049b8fc` and compared at
  `0x0047302c`/`0x00473044` use a validated index arena with iterative,
  visited-pair semantic equality. It preserves shared graphs, rejects cycles,
  and matches the compiler's null-child/null-next asymmetry.
- Public shortening is split into checked source-domain `shorten_bcc32` and
  byte/C-string `shorten_bcc32_bytes`, matching `0x0047206c` and
  `runtimeStrlen` `0x004809d0`.
- OMF accepts only explicit legal record codes inside complete object/library
  envelopes; embedded/trailing reserved records are errors.
- Linker emission validates fields that cleaned `0x0044f398`, `0x004720f8`,
  and `0x004721a0` obtain from one symbol. Alternate aliases include explicitly
  modeled flag-`0x80` parameter nodes counted by `0x004720dc` but skipped by
  mangled parameter emission at `0x00471784`.

## BCC32 reachability results

Dependent and concrete arithmetic, bitwise, shift, comparison, logical,
conditional, and `sizeof` template expressions were compiled directly with
BCC32 and inspected through OMF. Dependent forms were rejected or instantiated
as scalar values; every accepted concrete form folded to `$ii$<decimal>`. No
source form emitted a recursive bodyless `$` value. The controlled linker and
shortening matrices likewise found no new ordinary source spelling variance.

## Verification

- schema version 13 and JSON round trips;
- 20,000-node recursive graph stack/performance regression;
- full `cargo test --all-targets`, including live Wine/BCC32 compilation and
  the 89,159-name Tribes corpus;
- real `rbCore.lib`: 1,362 names;
- `cargo fmt --check`;
- `cargo clippy --all-targets -- -D warnings`.
