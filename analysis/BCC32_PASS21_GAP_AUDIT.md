# BCC32 pass-21 convergence audit

Date: 2026-07-15

Reports:

- `/tmp/pass21_mangler_zero_report.md`
- `/tmp/pass21_linker_zero_report.md`
- `/tmp/pass21_omf_zero_report.md`

The mangler and linker audits found zero new implementation/model gaps. A stale
introductory JSON-contract sentence was corrected from schema 16 to schema 17.

The OMF audit found that iterated COMDAT recursively validated its body but did
not share enumerated COMDAT's 1024-byte encoded Data-field cap. C2/C3 now apply
the cap before validation and name commit. Compact iterated encodings may still
expand beyond 1024 because TIS limits encoded bytes, not logical expansion.

Thirty-three OMF tests, all targets, live BCC32, strict Clippy, formatting, and
the 89,159-name corpus pass.

