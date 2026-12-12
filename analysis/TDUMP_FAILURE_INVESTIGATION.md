# TDUMP failure investigation

This note investigates the original 388 corpus records rejected by the Rust
parser. The `$4bool` Rust gap has since been fixed, leaving 387. It corrects an
earlier shorthand: the records do not all fail for the same reason.

## Root-cause accounting

| Primary cause | Records | Result |
|---|---:|---|
| TDUMP's `0xfe`-byte input copy | 52 | A 255-byte input loses its last byte before parsing. |
| Borland compiler name cap/hash truncation | 59 | The OBJ already contains an incomplete 251-byte grammar fragment with a two-character uniqueness suffix. |
| TDUMP qualified-name cursor over-advance | 272 | Every record contains a concrete length-prefixed qualified name whose encoded and TDUMP cursor boundaries differ. |
| Unsupported TDUMP type code `j` | 4 | Runtime-library `istream`/`ostream` overloads reach TDUMP's unknown-type error path. |
| Rust-only `$4bool` suffix gap (fixed) | 1 | TDUMP processes the name; fixed after this investigation. |

The active categories are mutually exclusive and total 387. Including the
fixed Rust-only record reproduces the original population of 388.

## Evidence

The analyzed executable is `reference/tdump/tdump.exe`, SHA-256
`df89eadcfe5614973c8121bfc1b83afab2e8b55fb4be18aee668a8bcb4112c35`.
The cleaned analysis database is `analysis/tdump-ghidra/project.gpr`. Ghidra
addresses below use image base `0x00400000`; Wine loads the same PE at that base
with entry point `0x00410000`.

### 1. TDUMP truncates 255-byte inputs

`demangleBorlandSymbol` at `0x00417d04` calls the copy routine with a literal
length of `0xfe` at `0x00417d6e`, then writes a terminator at `0x00417d86`.

A Wine/GDB trace of `mpmPopTable.obj` compared the source and copied tails:

```text
ORIGINAL_TAIL "LETTEEzxjx"
COPIED_TAIL   "LETTEEzxj"
ORIGINAL_TAIL "5tagPAzx72"
COPIED_TAIL   "5tagPAzx7"
```

Thus every 255-byte name is missing one byte before the grammar decoder sees
it. The failure is independent of Wine; it follows directly from TDUMP's PE
instructions and was observed at runtime.

### 2. Some names were already shortened by the compiler

The 59 names of length 251 end inside an encoded type and have two-character
uniqueness suffixes such as `p4`, `jW`, `k8`, or `1S`. Examples include:

```text
...TMouseButton12_TShiftSp4
...TDBNavigatorm11TVbxCon1S
```

These bytes are present in the OBJ itself. There is no complete grammar for
TDUMP (or another demangler) to recover. This is compiler/linker name-length
handling, not TDUMP's `0xfe` copy, because the records are 251 bytes before
TDUMP receives them. The two complete names of lengths 224 and 230 previously
placed here were re-audited and belong to the cursor-over-advance category.

### 3. TDUMP advances by rendered length instead of encoded length

`readLengthPrefixedName` at `0x00417050` isolates exactly the declared encoded
bytes. It then increments the returned length once for every `@` at
`0x004170ad`-`0x004170b7`, accounting for `@` rendering as `::`. Callers use
that expanded output length to advance the *input* cursor. Each qualified name
therefore skips one subsequent encoded byte per `@`.

The error check at `0x00417089` throws through TDUMP's non-local error routine
`0x0042c1c2` when the resulting bogus length exceeds the remaining input.
`demangleBorlandSymbol` catches it and emits the literal `...`/`...>` strings
at `0x004346ef`, `0x004346f4`, or `0x0043470c`.

Live trace, `SortableVectorPtr<TS::Poly*>::lessThan`:

```text
LENGTH_NAME cursor="7TS@Polyt1"
LENGTH_NAME cursor="1"
LENGTH_FAIL remaining=0 declared=1 cursor=""
TARGET_ERROR return=0x00417095
```

The first `7TS@Poly` renders one character longer (`TS::Poly`). TDUMP advances
one byte too far, skips the `t` in back-reference `t1`, then interprets `1` as
a fresh length field and throws.

Live trace, `TUIPart::Paint`:

```text
LENGTH_NAME cursor="13TUIPart@TType14TUIPart@TState"
LENGTH_NAME cursor="4TUIPart@TState"
```

The same over-advance drops the leading `1` from `14`, so TDUMP parses a
four-byte `TUIP` type and leaks the remainder as `[rt@TState]`.

Nested BC5 `std::rb_tree`/`std::pair` names exhibit the same mechanism. Short
forms silently lose later template arguments; long forms eventually reach the
same `0x00417089` declared-vs-remaining check.

An exhaustive byte-boundary audit was then run over every non-255/non-251
failure. For each decimal length field it compared:

1. the next encoded byte (`digits_end + declared_length`); and
2. TDUMP's next byte (`digits_end + declared_length + count('@')`).

Exactly 272 records have at least one such divergent boundary. After excluding
the four `j` records, there were zero records without a concrete over-advance
site. This includes the complete 224- and 230-byte `std::__distance` names.

### 4. TDUMP does not recognize type code `j`

Four symbols from `cw32.lib`/`cw32mt.lib` are:

```text
@ostream@$blsh$qj
@ostream@$blsh$quj
@istream@$brsh$qrj
@istream@$brsh$qruj
```

`appendDemangledType` at `0x004170cc` has no `j` case in its type dispatch.
Wine/GDB confirmed each target reaches the internal error throw at
`0x0042c1c2`; neighboring overloads using `d`, `f`, `g`, `i`, `l`, and `s` do
not. TDUMP consequently emits `...` (or `unsigned ...`) for these overloads.
This is a TDUMP grammar-version gap, not corrupt input.

### 5. One original record was not a TDUMP failure

```text
@binary_search$qpp23TS@ShapeInstance@Threadt1rxp23TS@ShapeInstance@Threadpqrxp23TS@ShapeInstance@Threadt1$4bool
```

TDUMP produces a stable, apparently complete signature and ignores the final
`$4bool`. It is the instantiated function's encoded `bool` return type. The
Rust AST now retains it as `FunctionSignature::return_type`, while string
rendering intentionally omits it to remain TDUMP-compatible. This reduced the
unusable records from 388 to 387.

## Consequences for the Rust implementation

The structured parser should not reproduce TDUMP's input-cursor corruption.
Encoded byte lengths and rendered string lengths need to remain separate. A
TDUMP-compatible renderer may optionally reproduce its lossy text, but the AST
parser should retain all recoverable template arguments and back-references.

The validation report should likewise distinguish:

1. irrecoverable compiler-truncated names;
2. TDUMP-truncated or TDUMP-corrupted oracle text;
3. structurally parseable names where Rust intentionally renders more detail;
4. genuine Rust parser gaps such as `$4bool`.
