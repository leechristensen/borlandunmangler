# BCC32 pass-22 clean convergence certificate

Date: 2026-07-15

This is the first full post-fix pass in which every independent audit returned
zero new confirmed gaps.

Evidence reports:

- `/tmp/pass22_mangler_zero_report.md`
- `/tmp/pass22_linker_zero_report.md`
- `/tmp/pass22_omf_zero_report.md`

The whole-mangler audit reconciled the 79-function cleaned Ghidra v18 export,
schema-17 `$j` provenance, all producers/wrappers, hidden equality and
back-reference behavior, parser, semantic encoder, JSON, rendering, and C
views. The linker audit reconciled selection/building, shared product-domain
validation, function-only serial wrappers, signed numeric formatting, scope and
identifier provenance, raw/semantic limits, and textual/OMF sinks. The OMF
audit reconciled every recognized record, encoded/expanded limits, FIXUP
geometry and thread state, COMDAT/LINSYM/NBKPAT association, module/library
reset and envelope behavior, and corpus-proven Borland variances.

Root final validation:

- `cargo fmt -- --check`: pass
- `cargo clippy --all-targets -- -D warnings`: pass
- `cargo test --all-targets`: pass
- live Wine/BCC32 source and backend-visibility PoCs: pass
- strict OMF regressions: 33/33
- TribesRebirth corpus: 89,159 unique decorated names, exact round trips

The semantic AST has no `original_encoding` field or fallback. Parsed
irreversible/ambiguous states use explicit provenance, and all semantic output
is derived from structured fields.

