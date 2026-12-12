# BCC32 pass-19 convergence audit

Date: 2026-07-15

Reports:

- `/tmp/pass19_mangler_zero_report.md`
- `/tmp/pass19_linker_zero_report.md`
- `/tmp/pass19_omf_zero_report.md`

Schema 17 models the non-injective `$j` writer at `0x004711d8`: producer-known
raw `u64` values retain equality identity and lose decimal trailing zeroes when
encoded, while parsed emitted digits explicitly have unknown raw provenance.
Impossible emitted trailing-zero spellings are rejected without retaining raw
input bytes.

Current-function serial wrappers now accept only actual builder products and
retain the 8192-byte mangler raw domain rather than applying a sink's 255-byte
cutoff. OMF maintains per-module frame/target THREAD definitions and prior-data
context for FIXUP, including same-record ordering, persistence, and reset.

Formatting, strict Clippy, all targets, live BCC32, 29 OMF tests, and the
89,159-name corpus pass. No `original_encoding` field or fallback exists.

