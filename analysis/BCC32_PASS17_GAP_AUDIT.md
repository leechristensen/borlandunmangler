# BCC32 pass-17 convergence audit

Date: 2026-07-15

Detailed reports:

- `/tmp/pass17_mangler_zero_report.md`
- `/tmp/pass17_linker_zero_report.md`
- `/tmp/pass17_omf_zero_report.md`

The linker truth table found zero new gaps. The mangler audit found one numeric
boundary bug: `parse_exception_helper_prefix` multiplied its reverse-base26
place once after the last digit, rejecting all valid seven-digit `u32` serials.
Checked accumulation now covers `308915776 -> AAAAAAB` through
`u32::MAX -> VXLRMXN` and rejects values above `u32`.

The OMF audit found three name-integrity gaps. Iterated COMDAT bodies now use
the stack-safe recursive LIDATA validator before committing their indexed name;
EXPDEF rejects ordinal zero; and the shared OMF index decoder rejects overlong
two-byte encodings below 128 while retaining canonical boundaries.

Twenty-three focused OMF tests, 47 cross-area mangler tests, formatting, strict
Clippy, and the rebuilt 89,159-name corpus pass. No encoder path uses retained
original bytes.

