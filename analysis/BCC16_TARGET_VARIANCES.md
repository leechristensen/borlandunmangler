# Borland C++ 5.2 16-bit-target mangling coverage

The available `BC5/BIN/bcc.exe` is Borland C++ 5.2 dated 1997-03-19
(SHA-256 `2bb13b2f8d26d1819b6daf28033c6ece38a6d3e22198d011d897a59e8adcacc0`).
The only other compiler binary available in both `TribesRebirth` and
`tribes-build-image` is the byte-identical BCC32 5.2 executable
(`69c0ac63d34cdf9c73566d81e92189c68ca17923bd890197c8a80bdd7b6f197f`).
No other Borland compiler version is present in the supplied trees.

Controlled sources `tests/bcc16_mangling_probe.cpp`,
`tests/bcc16_modes_probe.cpp`, and `tests/bcc16_legacy_conventions.cpp` were
compiled directly with `bcc.exe`; names were extracted from OMF records using
the Rust extractor. `tests/bcc16_compat.rs` asserts parse plus semantic encode
against every resulting name.

The shared grammar covers namespaces, templates, constructors/destructors,
conversion functions, data, operators, pointer kinds, huge pointers, member
data/function pointers, Pascal case conversion, cdecl, and fastcall. Target
differences proven by controlled output are:

- `__interrupt` emits `qi` after the calling-convention introducer, producing
  `@interrupt16$qqiv`; BCC32 rejects this target form.
- `__saveregs` emits `qg`, producing `@saveregs16$qqgi`; BCC32 rejects it.
- `__stdcall` and `__syscall` are rejected by `bcc.exe` in this mode.
- Source `near`, `far`, and `huge` pointer declarations emit `p`, `n`, and `up`
  forms respectively; all are represented by the existing structured type AST.
- Pascal output uppercases the complete decorated name (`@PASCAL16$QI`).

Rust therefore exposes `EncoderTarget::{Bcc32Win32, Bcc16}` and
`encode_for_target`. The existing `encode()` remains BCC32 Win32 by default;
the BCC16 mode additionally permits the proved interrupt and saveregs forms.
Decoder-only `syscall` remains an explicit error for both controlled targets.
