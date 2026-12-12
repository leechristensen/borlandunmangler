# BCC32 pass-20 convergence audit

Date: 2026-07-15

Reports and implementation evidence:

- `/tmp/pass20_mangler_zero_report.md`
- `/tmp/pass20_linker_zero_report.md`
- `/tmp/pass20_omf_zero_report.md`
- `/tmp/pass20_omf_implementation_report.md`

The mangler audit refined schema-17 `$j` provenance: an empty emitted digit
field uniquely proves raw zero, while only nonempty spellings remain unknown-
raw. The linker audit restricted structured current-function serial children
to direct Function products.

The OMF audit added compact, transactional FIXUP geometry for LEDATA, LIDATA,
and COMDAT; LIDATA leaf ranges are tracked iteratively without expanding repeat
counts. COMDAT continuation/local-bit state, LINSYM/NBKPAT association, record
interruption, and module reset are enforced. LEDATA and enumerated COMDAT apply
the exact 1024-byte data-field cap.

Thirty-two OMF tests, strict Clippy, all targets, live BCC32, and the 89,159-
name corpus pass. Semantic encoding remains entirely structured and has no
original-byte fallback.

