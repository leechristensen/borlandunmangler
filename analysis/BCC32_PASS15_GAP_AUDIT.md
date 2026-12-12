# BCC32 pass-15 convergence audit

Date: 2026-07-15

Independent whole-mangler, linker truth-table, and exhaustive OMF audits used
cleaned Ghidra export v18 and TIS OMF 1.1. Detailed ledgers:

- `/tmp/pass15_whole_mangler_report.md`
- `/tmp/pass15_linker_truth_table_report.md`
- `/tmp/pass15_omf_exhaustive_report.md`

The whole-mangler audit recovered an empty-prefix call to
`mangleEncodeTemplateStaticHelper` `0x004721e8` from caller `0x00408057`.
Schema 15 models this as `SymbolEntity::EmptyPrefixWrapper` around one ordinary
Data or Function entity, preserving function signatures, JSON, rendering, and
C summaries. Ordinary parsing remains provenance-neutral because its `@@...`
bytes are indistinguishable from a direct global-empty scope. Invalid wrapped
entity/name shapes and nested wrappers are rejected.

The linker truth table found that bare `@identifier` skipped data/scope checks
and that raw-selected policy could hide an invalid semantic AST. Bare-at values
now require exact raw identity, data classification, and absent scope. Every
linker request validates the semantic `mangleEncodeSymbol` product regardless
of the selected raw/semantic branch and reuses the validated encoding.

The OMF audit corrected PUBDEF/LPUBDEF Base Frame handling, transactional
non-null direct names, reserved COMENT/COMDAT/LINSYM/NBKPAT fields, MODEND bits,
and mandatory prefixes/exact tails for recognized structural records. A
record-by-record adversarial generator is retained at
`/tmp/pass15_omf_adversarial.pl`. TIS rules were not over-applied: 44 observed
Borland TLIB archives use composite dictionary block counts, so primality is
deliberately not enforced.

Fresh/live BCC32 PoCs cover the wrapper and linker identity forms. Formatting,
strict Clippy, all targets, live Wine/BCC32, and the 89,159-name Tribes round
trip pass. The final corpus contains 1,115 accepted OMF inputs and 835,708
extracted records. No semantic encoder path contains an `original_encoding`
fallback.

