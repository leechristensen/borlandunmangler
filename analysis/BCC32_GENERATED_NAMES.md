# BCC32 5.2 generated-name recovery

## Controlled object

`tests/bcc32_generated_names_probe.cpp` was compiled by the supplied BCC32 5.2
Win32 compiler with `-c -RT -v`. Names below were read directly from checksum-
valid OMF records, not from TDUMP. The object SHA-256 was
`01f90354c2bcf3b699a8756f3871b74eb52c927c3ba79a79bf8a5d1e521c1e51`
for the July 12 controlled build.

Local-class discriminators are frontend lexical-scope IDs, stored on the type
node before the mangler runs. `0x00471384` emits `0` for the function's outer
local scope and otherwise emits the stored decimal spelling followed by `@`.
This explains the controlled results:

- one class at function scope: discriminator `0`;
- identically named classes in the two nested branch scopes: `2` and `1`;
- identically named classes in `overloaded_local(int)` and
  `overloaded_local(double)`: each uses `0`, while the embedded enclosing
  signatures (`$qi` and `$qd`) make the names distinct.

There is therefore no additional overload-collision field. The semantic local
scope is `(lexical discriminator, enclosing function name and signature, local
class name)`.

## Template static data construction helpers

Instantiated static class objects emit both the ordinary object symbol and a
construction helper:

```text
@%StaticTemplate$ti%@object
@@$cf$@%StaticTemplate$ti%@object
```

The `$cf$` spelling is at `0x004920e8`. Its reference at `0x00430bbc` loads it
into EDX and calls `0x004721e8`. That function emits `@`, appends the EDX
prefix, calls the normal top-level mangler `0x00471f90`, and finally invokes
the fixed-limit shortener `0x0047206c` with `0xff`. The Rust AST represents
this as `SymbolEntity::TemplateStaticDataHelper`, rather than disguising
grammar delimiters as source identifiers.

## Translation-unit initialization and finalization

BCC32 groups generated startup and shutdown code into segment names formatted
as `_STCON%d_` and `_STDES%d_`. The literals are at `0x00493b47` and
`0x00493b51`; their only direct references are functions `0x00452698` and
`0x00452914`. These are OMF segment/helper names, not C++ decorated symbols,
so they correctly parse as `Undecorated` when encountered as symbol names.

Function-local static objects do not receive a separately linkable guard-name
symbol in controlled OMF. Their object/guard storage is represented by offsets
inside local data/segments. Global exception-support references such as
`@__InitExceptBlockLDTC` are ordinary external runtime function names, not a
separate name-mangling production.

## `@$xp$` published/Pascal metadata descriptors

`@$xp$` is the second flavor of the typed-descriptor encoder, not a different
payload grammar. The two literals are at `0x00492133` and `0x0049b8ee`.
`0x00435acc` and top-level dispatch `0x00471f90` select `xp` when descriptor
flag `0x00100000` is set, otherwise `xt`; both call `0x00472228`, passing only
the low CV flag bits into the ordinary recursive type encoder.

The only unconditional setter recovered is `0x00451458`, in BCC32's
Delphi/VCL published/Pascal metadata generation cluster (`0x00451560` and
`0x004518e0`). Controlled polymorphic `__declspec(delphiclass)`, `__published`,
`__automated`, property, and `__classid` declarations exercised that frontend
but did not externalize an `xp` linker symbol; their link-visible RTTI remains
`xt`. Thus `xp` is an internal metadata descriptor flavor in this compiler
mode, although Rust represents and encodes it explicitly as
`DescriptorFlavor::Published` using the Ghidra-proved shared payload grammar.

## Virtual-call thunk descriptors

`0x00471f08` looks up a six-dword thunk record through `DAT_004bbd0c`, copies
it locally, and emits these fields:

```text
@$vc<format>$<A + dispatch_kind><field_08>$<field_0c>$<field_10>$
```

The format digit is byte `+0x15` plus ASCII `1`; the dispatch letter is byte
`+0x14` plus `A`; the three numeric fields are record offsets `+0x08`, `+0x0c`,
and `+0x10`. `0x004710a8` emits one to four uppercase hexadecimal digits from
the low 16 bits, without leading zeroes or a sign branch. The producer can
select format 1 or 2. The shipped Borland libraries additionally contain the
compatible `N<magnitude>` negative form. Canonical `encode()` follows BCC32's
low-16-bit helper; `reemit_lossless()` reconstructs the compatible signed form
from parsed numeric semantics. Rust stores neither form as raw string components.
