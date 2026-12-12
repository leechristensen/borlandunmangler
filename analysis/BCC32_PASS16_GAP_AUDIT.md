# BCC32 pass-16 convergence audit

Date: 2026-07-15

Three stopping audits rechecked the schema-15 tree. Reports:

- `/tmp/pass16_mangler_final_report.md`
- `/tmp/pass16_linker_final_report.md`
- `/tmp/pass16_omf_final_report.md`

The linker truth table found no new gap. The mangler audit proved that generic
template-static/exception wrappers can receive `g_currentFunctionSymbol`, so
the previous data-only helper entity lost the wrapped signature. Schema 16 now
retains exactly one ordinary Data or Function entity for every nonempty helper.
Cleaned xrefs include `createExceptionHelperIdentifier` `0x00443b7c` callers
at `0x004381d3`, `0x004382df`, and `0x00436898`, followed by
`mangleEncodeTemplateStaticHelper` `0x004721e8`.

A disposable BCC32 5.2 copy with only the Ghidra-proven backend visibility byte
enabled emits checksum-valid OMF names
`@_$CHA$@pass16_exception_wrapper_probe$qi` and
`@_$ECTB$@pass16_exception_wrapper_probe$qi`; permanent live tests assert both.

The OMF audit restored TIS-legal null COMDEF names and added complete FIXUPP,
iterative recursive LIDATA, TYPDEF, LOCSYM, and SEGDEF validation. It preserves
real BCC32's zero overlay index variance. Twenty focused OMF tests and the full
1,115-input/89,159-name corpus pass.

All semantic wrapper bytes are derived from structured fields. Parsing and
encoding do not contain an `original_encoding` fallback.

