# BCC32 pass-10 gap audit

Date: 2026-07-14

This pass compared the Rust parser/encoder and OMF reader with the cleaned,
persistent BCC32 5.2 Ghidra program at
`analysis/bcc32-ghidra/project.gpr` (`bcc32.exe`). The clean export is
`/tmp/bcc32_cleaned_db_export_20260714_v18`: 79 functions,
`MODEL_AUDIT gaps=0`, `AUDIT auto_locals=0`, and `AUDIT auto_globals=0`.

The detailed parallel audit reports are retained at:

- `/tmp/pass10_equivalence_report.md`
- `/tmp/pass10_symbol_producers_report.md`
- `/tmp/pass10_parser_omf_report.md`

## Confirmed and corrected

- `compilerTypesEquivalent` (`0x0043dbc8`) recursively compares member-pointer
  children after owner-declaration identity. Permanent BCC32 proofs:
  `@member_signed_alias$qM5Ownerit1` and
  `@member_function_param_cv$qM5Ownerqpi$vt1`.
- Closure kind `0x1b` delegates nested signatures to
  `compilerFunctionShapesEquivalent` (`0x0043e340`) after hidden metadata
  comparisons. Permanent proofs: `@closure_param_cv$qynpqqrpi$vt1` and
  `@closure_signed_return$qynpqqri$it1`.
- Deep pointer/reference comparison is iterative. Two independently constructed
  8,200-pointer parameters compile to the exact 255-byte BCC32 spelling ending
  in `w9ue` without overflowing a 2 MiB Rust thread stack.
- Special operator selection (`0x00471ce0`, `0x00471b68`) permits free unary
  `operator &` and `operator *` to use `$badr`/`$bind` with one explicit
  parameter. Permanent proofs: `@$badr$qr11Pass10Unary` and
  `@$bind$qr11Pass10Unary`.
- `parse_bcc32_object_symbol` no longer invents frontend-truncation provenance
  from an invalid 251-byte `@%T...` prefix. Callers must make the independent
  assertion through `preserve_bcc32_frontend_truncated`.
- LNAMES/LLNAMES changes are transactional, rejected records cannot poison any
  indexed consumer, module boundaries reset accepted names, and arbitrary or
  incomplete record streams no longer count as legal OMF envelopes.

The BCC32 sources and exact direct-OMF expectations are in `tests/`, including
`bcc32_pass10_equivalence_probe.cpp`,
`bcc32_pass10_free_unary_operator_probe.cpp`, and the generated
`bcc32_pass10_saturation_repeat_probe.cpp` case.

## Remaining conservative completeness work

The cleaned compiler compares some state that the mangled bytes do not expose:
function flag masks `0x7f4d`/`0xff4d`, pointer qualifier bits outside emitted
`0x83`, named/template declaration identity, the two `AnonymousOrEmpty`
compiler kinds, internal kind `0x1c`, and recursive bodyless template-value
kinds 10..19, 31..35, 41..42, and 50..53. No ordinary BCC32 5.2 source form was
found for these distinctions. They remain explicit unchecked items in
`/tmp/borland_mangling_encoder_gaps.md`; parsed bytes must not infer equality
for any of them.
