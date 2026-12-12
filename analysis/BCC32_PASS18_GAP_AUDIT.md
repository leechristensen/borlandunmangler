# BCC32 pass-18 convergence audit

Date: 2026-07-15

Reports:

- `/tmp/pass18_mangler_zero_report.md`
- `/tmp/pass18_linker_zero_report.md`
- `/tmp/pass18_omf_zero_report.md`

The linker audit found zero gaps. The mangler audit recovered signed-decimal
reinterpretation at `runtimeUnsignedToAscii` `0x004861d4` and its radix wrapper
`0x004862b4`. A shared formatter now matches high-bit `u32` array bounds,
wrapped alias byte counts, and current-function serials at the signed boundary.

The OMF audit rejects reserved target method T3 in FIXUPP target THREAD and
MODEND explicit target fields, and validates GRPDEF group-name indexes against
the current module's LNAMES/LLNAMES stream. Positive and adversarial 16/32-bit
forms are covered.

Schema 16 remains unchanged. Formatting, strict Clippy, all targets, live
Wine/BCC32, 26 OMF tests, and the 89,159-name corpus pass. Semantic encoding
uses only structured AST state and never original input bytes.

