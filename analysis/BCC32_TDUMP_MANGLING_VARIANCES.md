# BCC32 5.2 vs TDUMP 5.0.13.1 name-mangling variances

## Scope and provenance

- Compiler: `BC5/BIN/bcc32.exe`, SHA-256
  `69c0ac63d34cdf9c73566d81e92189c68ca17923bd890197c8a80bdd7b6f197f`.
- Compiler banner: `Borland C++ 5.2 for Win32`, copyright 1993–1997.
- Dumper: `reference/tdump/tdump.exe`, version 5.0.13.1, SHA-256
  `df89eadcfe5614973c8121bfc1b83afab2e8b55fb4be18aee668a8bcb4112c35`.
- BCC32 was imported and analyzed in the dedicated Ghidra project at
  `analysis/bcc32-ghidra/project.gpr`.
- TDUMP was imported and analyzed independently at
  `analysis/tdump-ghidra/project.gpr`.
- Results were checked against controlled BCC32-produced OMF objects, raw OBJ
  bytes (`strings`), TDUMP raw-name output (`-m`), and the previously proved
  TDUMP decoder control flow in `TDUMP_FAILURE_INVESTIGATION.md`.

The central result is that BCC32's emitter and TDUMP's decoder are not the same
revision and do not implement perfectly inverse operations.

## Confirmed variances

### 0. Pointer-level cv qualifiers are positioned differently by TDUMP

Controlled BCC32 output distinguishes `const int *` (`pxi`) from `int * const`
(`xt1`, where `t1` references the earlier `int *`). The old implementation
rendered both as `const int *`. BCC32's nesting makes the distinction explicit:
qualifiers before an indirect type qualify the pointer; qualifiers after `p`
qualify its pointee. The Rust AST and renderer now preserve that distinction.

The same rule applies to member-function cv qualifiers. BCC32 emitted
`M1Cxwqs$i` for `int (C::*)(short) const volatile`; TDUMP commonly suppresses
the function signature when it appears inside a type descriptor.

### 1. BCC32 emits type code `j`; TDUMP does not decode it

Controlled declarations:

```cpp
void Probe::signed64(__int64) {}
void Probe::unsigned64(unsigned __int64) {}
```

BCC32 emitted:

```text
@Probe@signed64$qj
@Probe@unsigned64$quj
```

Thus `j` is BCC32's `__int64` base-type code and `u` composes with it for
`unsigned __int64`.

Static BCC32 evidence:

- Ghidra `004959cc`: the compiler token string `__int64`.
- Ghidra `004942bc`: its token-table pointer.
- Ghidra `0049b5c6`: display/type string `__int64`.
- Ghidra `0049b5ce`: display/type string `unsigned __int64`.
- Ghidra `0049b500` and `0049b504`: the corresponding display-table slots.

TDUMP reaches its demangler error throw at `0042c1c2` when it consumes `j`.
This is a decoder grammar gap, not a corrupt object or a Rust-parser invention.

### 2. BCC32 length prefixes count encoded bytes; TDUMP advances by rendered characters

Controlled declaration using a qualified type twice caused BCC32 to emit:

```text
@Probe@qualified$q19Probe@QualifiedTypet1
```

`Probe@QualifiedType` is exactly 19 encoded bytes. BCC32 therefore emits the
correct byte count and then the valid type back-reference `t1`.

TDUMP's length-prefixed-name helper renders embedded `@` as `::` and returns
the rendered length. Its caller advances the encoded-input cursor by that
larger value. Each embedded `@` therefore advances one byte too far. Here it
skips the `t` and tries to parse `1` as the next type.

The same mechanism is visible in a larger controlled template name:

```text
@binary_search_probe$qpp19Probe@QualifiedTyperpx19Probe@QualifiedTypet2
```

This is a TDUMP cursor-accounting defect. BCC32's emitted length and backref are
internally consistent.

### 3. BCC32 shortens decorated names longer than 251 bytes to 255 bytes

BCC32 documents `-iN` as `Max. identifier length` and rejects `-i255`; 250 is
the accepted maximum. A controlled 300-character source identifier compiled
at adjacent limits produced:

| `-iN` | Unshortened decorated length | Emitted length | Emitted tail |
|---:|---:|---:|---|
| 246 | 250 | 250 | `AAAAA$qi` |
| 247 | 251 | 251 | `AAAAA$qi` |
| 248 | 252 | 255 | `AA$qzzyG` |
| 249 | 253 | 255 | `AAA$zzw3` |
| 250 | 254 | 255 | `AAAAzzvx` |

The exact transformation is:

```text
shortened = full_decorated_name[0..251] + "zz" + two_character_digest
```

So `zz` is a compiler shortening marker and the last two characters are a
name-dependent digest. The compiler deliberately discards whatever grammar
tail lies after byte 251. Such a symbol is linkable but no longer fully
demangleable; a decoder must represent it as a shortened/opaque name rather
than claim a syntax error in the retained prefix.

This experiment also separates two independent limits:

- BCC32's threshold: shorten when the complete decorated spelling exceeds 251
  bytes, producing 255 bytes.
- TDUMP's input copy: retain only `0xfe` (254) bytes, dropping the last digest
  byte from every 255-byte BCC32 symbol.

The latter was dynamically proved in TDUMP and explains the corpus's
255-byte-copy failures. It is not BCC32 producing a malformed OMF name.

## Behaviors that are not BCC32/TDUMP grammar disagreements

- `$4bool` return-type suffixes are emitted by BCC32 for applicable template
  instantiations. TDUMP can consume the structure but its compatibility
  rendering omits the return type. This is a presentation loss, not necessarily
  a parse failure.
- A `zzXY`-shortened symbol is intentionally non-reversible. No demangler can
  reconstruct the discarded suffix from the two-character digest.
- Names containing qualified length-prefixed components are valid BCC32 names;
  TDUMP's failure on them comes from mixing output length with input length.

## Consequences for the Rust parser

The Rust representation should preserve these distinctions structurally:

1. Parse `j` as signed `__int64`; parse `uj` as unsigned `__int64`.
2. Advance length-prefixed inputs by encoded byte count only.
3. Recognize a terminal `zzXY` shortening marker at the compiler boundary and
   retain the 251-byte prefix plus digest as structured opaque-shortening data.
4. Do not imitate TDUMP's 254-byte copy truncation.
5. Preserve an encoded return type in the AST even when TDUMP-compatible string
   formatting elects not to show it.

## Reproduction artifacts

- Controlled source: `/tmp/bcc_mangle_probe.cpp`
- Identifier-limit source: `/tmp/bcc_identifier_limit.cpp`
- BCC32 Ghidra helpers:
  - `analysis/ghidra/TraceBccStrings.java`
  - `analysis/ghidra/FindBccShortener.java`
  - `analysis/ghidra/FindBccMangler.java`
  - `analysis/ghidra/DecompileBccCandidates.java`
- TDUMP dynamic proof: `analysis/wine/tdump-demangler.gdb`
