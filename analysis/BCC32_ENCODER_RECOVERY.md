# BCC32 5.2 encoder recovery

## Located encoder cluster

The compiler's mangling implementation is centered at Ghidra addresses
`0x00471078` through `0x004722a8`.

| Address | Recovered role |
|---|---|
| `0x00471078` | Append one byte from EAX to the global mangling buffer. |
| `0x00471090` | Append a NUL-terminated string. |
| `0x004710a8` | Append an integer using the compiler digit table. |
| `0x00471110` | Recursively emit qualified scopes separated by `@`. |
| `0x00471164` | Emit an identifier or `%...%` template component. |
| `0x004711a8` | Emit a decimal length. |
| `0x004711d8` | Emit a nonzero unsigned 64-bit value as decimal digits for `$j`. |
| `0x004712b4` | Emit a qualified symbol/name chain. |
| `0x00471320` | Emit leading `@` plus scope/name discriminator state. |
| `0x00471370` | Emit a scoped, separately supplied identifier. |
| `0x00471384` | Emit a length-prefixed named type. |
| `0x004714e0` | Emit `q` and calling-convention token (`c/p/r/f/s`). |
| `0x00471580` | Recursive type encoder. |
| `0x00471784` | Emit function parameter types and repeated-type references. |
| `0x004718a4` | Emit the full operator-token table. |
| `0x00471b68` | Emit special operator names following `$b`. |
| `0x00471ce0` | Dispatch function/special-name encoding. |
| `0x00471da0` | Emit template arguments (`i`, `j`, `m`, `g`, `t`). |
| `0x00471f08` | Emit virtual thunk metadata. |
| `0x00471f90` | Top-level compiler symbol encoder dispatch. |
| `0x0047206c` | Final identifier shortening and four-character digest. |
| `0x004720dc` | Compute four-byte parameter slots for legacy linker decoration. |
| `0x004720f8` | Compiler-facing C/C++ linker-name builder. |
| `0x004721a0` | Linker-name wrapper enabling the parameter-byte suffix. |
| `0x004721b8` | Encode a symbol with a caller-provided suffix. |
| `0x00472228` | Typed-descriptor encoder entry point; initializes buffer. |

The typed-descriptor literal `@$xt$` at `0x00492139` references
`0x00435acc`, which calls `0x00472228`. A second `@$xt$` literal at
`0x0049b8f4` references the top-level dispatch at `0x00471f90`.

## Shortening algorithm

`0x0047206c` receives the maximum output length in EAX and the completed
spelling in EDX.

```text
if strlen(name) > limit - 4:
    sum = byte_sum(name[limit - 4 ..])
    name = name[0 .. limit - 4]
    append four base-63 digits of sum, most significant first
    name[limit] = NUL
```

The alphabet at `0x0049b77f` is:

```text
zyxwvutsrqponmlkjihgfedcba0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_
```

The digits are produced by repeated division by 63. The least-significant
digit is written at `limit - 1`, then preceding positions. There is no separate
`z` marker: leading `z` characters simply represent zero high digits.

For the controlled full spelling `@` + 250 `A` bytes + `$qi`, limit 255 keeps
the first 251 bytes. The discarded `$qi` bytes sum to 254, whose four digits
are `zzvx`, reproducing BCC32's emitted suffix exactly.

## Current semantic encoder status

`src/encode.rs` implements semantic emission without consulting or storing
`original_encoding`. It covers unknown/null, primitive, named, qualified,
signedness, pointer/reference (including `um`), array, function, closure,
member pointer, scope, every template
argument branch, every operator token, `xt`/`xp` descriptors, virtual thunks
(formats 1/2 and the recovered low-16-bit numeric helper),
template-static helpers, anonymous slots, the fixed internal buffer, and final
shortening. The complete direct corpus has 89,021 byte-exact canonical BCC32
names, 23 separately classified compatible signed-magnitude thunk spellings,
and 53 final-shortened plus 62 frontend-truncated irreversible names; there are
no opaque semantic fallbacks. A later whole-cluster Ghidra typing
pass exposed one latent encoder capability not reached with a nonzero controlled
frontend value: `$j` calls `0x004711d8` with the address of a 64-bit field and
can emit unsigned decimal digits. Rust currently preserves the observed empty
form only; this is tracked explicitly in the recovery checklist.

## Persisted Ghidra semantic model

`analysis/ghidra/RecoverBcc32Mangler.java` applies the recovered model directly
to `analysis/bcc32-ghidra/project.gpr`. It defines `BccTypeNode`,
`BccSymbolNode`, `BccScopeNode`, `BccTemplateArgument`,
`BccOperatorRecord`, and `BccVirtualThunkRecord`; assigns EAX/EDX/ECX-backed
function parameters; names the mangling globals; and gives every function in
the `0x00471070`-`0x004722a8` mangling range an evidence-backed prototype.
Consequently the decompiler renders semantic expressions such as
`function_type->calling_convention`, `type->kind`, and
`mangleShortenIdentifier(limit, name)` instead of hidden `in_EAX` values and
anonymous `FUN_` calls.

The same script persists semantic parameter, register-local, stack-local, and
global names. Notable stack state now appears as `decimal_divisor`/`digit`,
`back_reference_types[36]`, and the virtual-thunk fields `thunk_header`,
`field_10`, `dispatch_kind`, and `format_version`. Register temporaries carry
roles such as `payload_start`, `candidate_index`, `operator_token`,
`scope_symbol`, and `digest_sum`. Compiler state and sentinel globals are named
for their proven uses, including `g_mangleCursor`,
`g_forceExplicitCallingConvention`, `g_virtualThunkIdentifierKind`,
`g_typedDescriptorIdentifierKind`, `g_templateIdentifierKind`, and
`g_enableCppLinkerNames`.

Call-site register tracing also proves the full signatures omitted by the
initial pass: `mangleEmitFunctionNameAndSignature(scope_symbol,
function_symbol, use_alternate_kind)` uses EAX/EDX/ECX, while
`mangleEncodeTypedDescriptor(type, qualifiers, prefix)` uses EAX/EDX/ECX.

The final structure pass separates `BccPointerType`, `BccArrayType`,
`BccFunctionType`, `BccNamedType`, `BccMemberPointerType`,
`BccFunctionSymbol`, and `BccLinkerSymbol`; defines parameter, identifier,
scope-link, owner, and enclosing-declaration records; and models the thunk stack
copy as one `BccVirtualThunkRecord thunk`. `AuditBcc32ModelGaps.java` verifies
zero residual `field_0x`, `parameter[...]`, identifier `+0x0e`, or symbol-link
`+0x10` expressions in the complete mangler range.

Runtime helpers are now named and prototyped from exact instructions:

- `0x00401213` / `0x004012d6`: unsigned 64-bit divide/remainder, dividend in
  EDX:EAX, divisor at stack `+4/+8`, result in EDX:EAX, `ret 8`;
- `0x0043dbc8`: recursive compiler type-equivalence predicate with left/right
  types in EAX/EDX and comparison mode in ECX;
- `0x004809a0`, `0x004809d0`, and `0x004862b4`: `strcpy`, `strlen`, and the
  unsigned integer-to-ASCII wrapper.

## `$j` raw value domain

`0x00471e4f` passes `&value_record->value` to `0x004711d8`. The field and all
arithmetic are unsigned 64-bit. Zero emits no bytes. For a nonzero value, the
helper emits a quotient digit, destructively replaces the field with its
remainder, divides the decimal divisor by ten, and continues only while that
remainder is nonzero. It therefore drops trailing decimal zeroes: raw `1`,
`10`, and `100` all emit `1`, while `120` emits `12`. There is no sign test or
minus emission in the dispatcher or helper.
Controlled source values `7`, `4294967297`, and `-4294967297` all reach this
branch with the frontend-filled record value zero, so negative source values are
frontend-unreachable in BCC32 5.2's emitted spelling rather than represented by
a separate sign. Rust models the non-injective mangler domain explicitly:
producer-known ASTs retain the raw `u64`. Parsing an empty field recovers exact
raw zero because no nonzero input can omit every digit; parsed nonempty fields
retain canonical emitted digits with unknown-raw provenance. A nonempty emitted
spelling cannot end in zero; signed, leading-zero, trailing-zero, and overflow
spellings fail.

## Controlled linkage spellings

`bcc_linkage_probe.cpp` established the top-level linkage decision directly
from PUBDEF records:

| Declaration | Emitted name |
|---|---|
| `extern "C" __cdecl cdecl_c` | `_cdecl_c` |
| `extern "C" __stdcall stdcall_c` | `stdcall_c` |
| `extern "C" __fastcall fastcall_c` | `@fastcall_c` |
| `extern "C" __pascal pascal_c` | `PASCAL_C` |
| C++ `cpp_function(int)` | `@cpp_function$qi` |
| C++ or C data | leading underscore (`_cpp_data`, `_c_data`) |

An `@fastcall_c` spelling has no C++ signature delimiter and is correctly
treated as undecorated by the semantic parser.

## Controlled templates and generated symbols

- Enums are length-prefixed named types (`5Color`).
- Multidimensional arrays emit one `a<bound>$` layer per dimension.
- Integral template values normalize to signed decimal text regardless of
  source spelling; char, bool, and enum values use the same `$i` form.
- Global and function addresses use `$g`; member addresses use
  `$m<type>$<owner>$<member>`.
- Cast null global pointers use `$i<pointer-type>$0`; cast null member pointers
  trigger a reproducible compiler internal error.
- Default template arguments are expanded into instantiated names.
- Template-template parameters are rejected by this compiler.
- Anonymous namespaces use `__UNNS__<source-basename>` as an ordinary scope.

## Reproduction

- `analysis/ghidra/TraceBccStrings.java` traces encoder literals.
- `analysis/ghidra/DecompileBccCandidates.java` decompiles the encoder cluster.
- `analysis/ghidra/ExportBccEncoderListing.java` exports exact instructions,
  including implicit EAX token arguments lost in decompiler output.

## Live source-to-OMF conformance

The second whole-mangler audit adds live compiler-backed token production.
`tests/bcc32_source_conformance.rs` builds the controlled C++ sources with
BCC32, extracts their OBJ records with `dump_omf`, and checks semantic and JSON
round trips against `tests/bcc32_token_expectations.txt`. See
`BCC32_SOURCE_TOKEN_PROOFS.md` for the reachable-token matrix and the explicitly
documented internal-only Ghidra branches.
