# BCC32 pass-13 independent convergence audit

Date: 2026-07-15

Three fresh read-only agents independently audited the schema-14 tree against
the cleaned persistent BCC32 database and export
`/tmp/bcc32_cleaned_db_export_20260714_v18` (79 functions; zero model,
automatic-local, or automatic-global audit gaps). Their detailed ledgers are:

- `/tmp/pass13_encoder_grammar_report.md`
- `/tmp/pass13_type_equivalence_report.md`
- `/tmp/pass13_linker_omf_report.md`

The grammar audit accounted for every `mangleEncodeSymbol` branch, type kind,
template argument, operator table, numeric guard, fixed-buffer boundary,
wrapper, and shortener. The equality audit accounted for every
`compilerTypesEquivalent`, function-shape, recursive template-value, and
parameter-reuse branch. Neither found a new gap.

The linker/OMF audit found two gaps. First, on the direct ordinary path,
`shouldUseEncodedLinkerName` `0x0044f398` tests the same `symbol->scope` that
`mangleEncodeSymbol` `0x00471f90` emits through `mangleEmitScopeChain`
`0x00471110`. Rust now requires scope presence in context and AST to agree on
that path. Class `0x0e`, flag `0x200`, typed-descriptor, and virtual-thunk paths
remain exempt because owner/special producers break that relation. A permanent
BCC32 source test proves `@Pass13Scope@scoped_data`.

Second, TIS OMF 1.1 defines a zero-length IMPDEF entry name as its Internal
Name and a zero-length EXPDEF internal name as its Exported Name. The COMENT
extractor now resolves both inherited forms instead of emitting an empty
symbol; adversarial tests cover record types 88/A0, nonempty controls, and
truncation.

Post-fix focused linker, old-linker-invariant, and OMF tests pass. The complete
all-target suite also passes, including live Wine/BCC32 generation and the
89,159-name Tribes corpus. No semantic encoding path contains or consults an
`original_encoding` fallback.

