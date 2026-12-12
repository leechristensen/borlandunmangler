# BCC32 pass-14 convergence audit

Date: 2026-07-15

Three independent audits examined the post-pass-13 tree against cleaned Ghidra
export v18 and, for OMF container semantics, TIS OMF 1.1. Detailed reports:

- `/tmp/pass14_parser_ast_report.md`
- `/tmp/pass14_provenance_linker_report.md`
- `/tmp/pass14_omf_corpus_report.md`

The parser/AST/JSON/render/C audit found no new gap. The linker audit narrowed
the owner-derived scope exception: class `0x0e` and flag `0x200` allow an AST
scope with absent `symbol->scope`, but non-absent `symbol->scope` must still
appear in the AST because `mangleEncodeSymbol` `0x00471f90` emits it before the
owner-derived name. Typed-descriptor and virtual-thunk dispatch remain exempt.

The OMF audit closed four strict record families: complete C4/C5 LINSYM and
C8/C9 NBKPAT tuples (validated even for logical-name index zero); exact
THEADR/LHEADR and MODEND/MODEND32 payloads; exact recognized IMPDEF/EXPDEF
payload exhaustion; and legal COMDEF/LCOMDEF Data Type and numeric-leaf domains.
Malformed optional records contribute no partial symbols; malformed mandatory
module envelope records reject the object.

Fresh BCC32/TLIB controls and the rebuilt corpus remain stable: 1,117 input
paths, 969 unique binaries, 1,115 OMF inputs accepted, the same two non-OMF GL
files rejected, 89,159 decorated names, and 1,362 names from `rbCore.lib`.
Formatting, strict Clippy, the complete all-target suite, live Wine/BCC32, and
the corpus round trip all pass. Semantic encoding remains entirely AST-derived
without `original_encoding`.

