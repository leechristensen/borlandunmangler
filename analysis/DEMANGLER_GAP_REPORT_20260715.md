# BCC32 Demangler Gap Report — `borlandunmangler`

_Generated 2026-07-15. Revised same day (pass-26) with a read-only audit of the
persisted Ghidra database, live BCC32/Wine probes, and 89,159-name corpus verification._

## Context

`borlandunmangler` parses (demangles) Borland C++ (bcc32 5.2) linker names. Its
correctness is anchored to the compiler's actual name *encoder*, reverse-engineered from
`bcc32.exe` (SHA-256 `69c0ac63d34cdf9c73566d81e92189c68ca17923bd890197c8a80bdd7b6f197f`,
shipped in `tribes-build-image/BC5/BIN/`) and decompiled to C in
`/tmp/bcc32_cleaned_db_export_20260715_fresh2/` (79 functions, the `mangle*` core at
`0x471070`–`0x4722dc`).

This report compares **every token/rule the encoder emits** against **what the demangler
parses**. Encoder references are `functions/<addr>_<name>.c:<line>`; demangler references
are `src/parser.rs:<line>` unless noted.

### Ghidra-database grounding

Pass 26 re-opened `analysis/bcc32-ghidra/project.gpr:/bcc32.exe` read-only and checked
the claims against the database, rather than trusting prose or an old decompiler export.
The program SHA-256 is
`69c0ac63d34cdf9c73566d81e92189c68ca17923bd890197c8a80bdd7b6f197f`.
The audit decompiled and asserted facts in these database functions:

| Address | Database label | Grounded fact |
|---|---|---|
| `0x00471580` | `mangleEmitType` | kind `0x16` emits `q<params>$[x][w]<related_type>` |
| `0x00471320` | `mangleEmitAtAndScope` | guarded separator construction and `+0x2f` |
| `0x00471f90` | `mangleEncodeSymbol` | distinguished-owner force value is `4` |
| `0x004718a4` | `mangleEmitOperatorName` | default token is the `"?"` pool entry |
| `0x00471f08` | `mangleEmitVirtualThunk` | thunk wire layout |
| `0x00452a50` | `compilerFindOrCreateVirtualThunkSymbol` | thunk format is derived from a boolean |
| `0x004710a8` | `mangleAppendHexInteger` | emits unsigned low-16-bit hexadecimal only |
| `0x00471110` | `mangleEmitScopeChain` | runtime special-scope substitution |

The machine-readable audit completed **48/48 assertions**. Its checked-in output is
`analysis/DEMANGLER_GAP_REPORT_20260715_GHIDRA_AUDIT.txt`; the reproducer is
`analysis/ghidra/GroundDemanglerGapReport.java`. Run it with:

```sh
analyzeHeadless analysis/bcc32-ghidra project -process bcc32.exe -noanalysis -readOnly \
  -scriptPath analysis/ghidra -postScript GroundDemanglerGapReport.java audit.txt
```

The fresh decompilation set is
`/tmp/bcc32_cleaned_db_export_20260715_fresh2/` (79/79 functions exported).

### What the pass-26 revision changes

The first draft of this report listed four "gaps" from a purely *static* reading of the
export. This revision re-derives the token ground truth (the encoder's string tables are
**not** in the functions-only export — they were dumped straight from `bcc32.exe`, see the
[appendix](#appendix--decoded-encoder-token-tables)) and then **verifies each claim
against real behavior**: live BCC32 5.2 compiles under Wine, plus the 89,159-name
`tribesrebirth` corpus of real bcc32-emitted OMF symbols. The result is a sharp
reclassification:

| # | Claim (first draft) | Pass-26 verdict | Database-grounded evidence |
|---|---|---|---|
| 1 | Function-type CV dropped/misattributed | **REFUTED** | `0x471580` recurses into `related_type` after `x/w`; live return-CV probes emit `qpqv$xi`, `$wi`, `$xwi` |
| 2 | `+0x2f` scope separator `/ 1 3 5` not modeled | **PARTLY CONFIRMED**: only `1/3/5`; latent | `0x471320` append guard makes `/` impossible; no occurrence in the corpus |
| 3 | `$b?` operator fallback rejected | **CONFIRMED POLICY EXCLUSION** | `0x4718a4` default plus DB string `0x49b7bf = "?"` |
| 4 | Virtual-thunk version/sign gaps | **REFUTED as demangler gaps** | `0x452a50` produces format `0/1` only; `0x4710a8` irreversibly emits unsigned low-u16 |

**Headline: the demangler has no
confirmed reachable gap.** Every token BCC32 5.2 actually emits for legal Win32 source —
primitives, all three indirection families (`p/r`, `n/m`, `up/um`), signedness
(`zc`/`u*`), arrays, member pointers (`M`) *including member-function CV*, closures
(`yn/yf`), the full 48-entry operator table, ctor/dtor/conversion (`$bctr`/`$bdtr`/`$o`),
templates (`t/i/j/g/m` + CV), parameter back-references (`tN`), calling conventions (a
superset of what bcc32 emits), typed descriptors (`@$xt$`/`@$xp$`), virtual thunks
(`@$vc`), exception helpers, `$cf$` static helpers, `$vsn`/`$vsf` slots, and 255-byte
shortening — is parsed, and the full corpus round-trips (`cargo test` green:
`tribesrebirth_corpus`, `token_proof_manifest`, `mangling_tokens`). The four items below
reduce to one unmodeled internal separator family (`1/3/5`) and one deliberate policy
exclusion (`$b?`). The alleged function-CV and virtual-thunk gaps were interpretation
errors and are corrected below.

This reconciles the apparent contradiction with the 24-pass "0 gaps" ledger and the
159-row proof manifest: the first draft's higher severities came from static reasoning
without the reachability checks the manifest already encodes.

---

## Claim 1 — Function-type CV qualifiers  (verdict: **REFUTED**)

**First-draft claim.** For a function *type* (kind `0x16`),
`functions/00471580_mangleEmitType.c:66-78` emits the function's own const/volatile as
`x`/`w` **after** the parameter list's `$`, right before the return type
(`q…$x<ret>`); the parser's `q` branch (`parser.rs:1207-1220`) does `expect('$')` then
`parse_type`, whose leading `parse_cv` (`parser.rs:1028`) would eat those bytes as the
*return type's* qualifiers. `Type::Function` (`src/ast.rs:358-368`) also has no
`qualifiers` field.

**What Ghidra actually proves.** Database function `mangleEmitType` at `0x00471580`
emits the wire sequence

```
q <calling-convention> <parameters> $ [x] [w] <related_type>
```

and then recurses with `type = type->related_type`. The database does not identify bits
`4` and `8` as CV on the function node. Because they immediately prefix the related
(return) type, treating them as return-type qualifiers is the faithful wire parse.

This was confirmed with a source-reachable BCC32 probe (`typedef const int (*T)()` and
the volatile/CV variants):

```
@takes_const_return$qpqv$xi
@takes_volatile_return$qpqv$wi
@takes_cv_return$qpqv$xwi
```

The Rust parser's `parse_type` consumes those leading `x/w` bytes as qualification of
the return type, exactly matching BCC32 output. Adding CV to `Type::Function` would move
the qualifiers to the wrong AST node.

**Separate member-function evidence.** Live BCC32 5.2 encodes member-function CV on the
**member-pointer** (encoder case `0x19`, `mangleEmitType.c:89-98`: `M` + class + `x`/`w` +
pointee), *not* on the function type (case `0x16`). Compiled under Wine:

```
void takes_const(void (C::*)() const)   →  @takes_const$qM1Cxqv$v
void takes_vol  (void (C::*)() volatile)→  @takes_vol$qM1Cwqv$v
void takes_plain(void (C::*)())         →  @takes_plain$qM1Cqv$v
int  D::m() const                       →  @D@m$xqv          (top-level sig CV)
int  G::h(int,char) const volatile      →  @G@h$xwqic
```

The demangler parses all of these correctly — e.g. `@takes_const$qM1Cxqv$v` →
`takes_const(void (C::*)() const)`. The `x` is captured as a `Type::Qualified` wrapper on
the member-pointer's pointee, so the absent `Type::Function.qualifiers` field is moot for
real encodings. Top-level signature CV (`$xq`, `$xwq`) is handled by
`parse_function_signature` (`parser.rs:744-760`).

**Disposition.** No parser or AST change is needed. This claim must not remain on a gap
tracker: the proposed fix would make correct return-CV encodings semantically wrong.

---

## Gap 2 — Scope-kind separator family `1/3/5` (`+0x2f`)  (verdict: **CONFIRMED latent branch**)

**What the compiler can emit.** At `0x00471320`, Ghidra shows
`separator_value = (scope linkage flag 0x40 ? 2 : 0) | force_separator`, followed by an
append only when either input is nonzero. `mangleEncodeSymbol` at `0x00471f90` supplies
force value `4` for the distinguished-owner condition. Therefore the appended byte can
only be:

| Condition | Value | Wire byte |
|---|---:|---|
| scope flag only | `2 + 0x2f` | `1` |
| force flag only | `4 + 0x2f` | `3` |
| both | `6 + 0x2f` | `5` |

The earlier `/` claim was wrong: `/` would require value zero, but value zero fails the
append guard. It is not a BCC32 production from this function.

**What the demangler does.** The only scope separator it recognizes is `@`
(`split_scopes` `parser.rs:486`). It has no `+0x2f` production, and synthetic `1/3/5`
forms are instead read as an operator discriminator:

```
@Foo@1$badd$qv  →  "Foo::operator +[borland#1]()"
@Foo@3$badd$qv  →  "Foo::operator +[borland#3]()"
@Foo@5$badd$qv  →  "Foo::operator +[borland#5]()"
```

**Why it is not a demonstrated source gap.** The 89,159-name corpus contains no
confirmed `@1$`, `@3$`, or `@5$` scope separator. The names that *look* like the separator —
`@BayWatch@3$vsn` (×288), `@…@3$vsf` (×209), `@…@4$vsf` (×126) — are **not** it. In those
names the leading digit is the distinguished vtable symbol's numeric identifier, which
the parser already models as an `anonymous_compiler_slot` index (verified: index tracks
the digit; the whole corpus round-trips byte-exactly). `$vsn`/`$vsf` come from
`compilerEmitVirtualTableEntries` (`0x450814`) via `mangleEncodeSymbolWithSuffix`, not
from the separator path.

**Assessment.** A genuine internal encoder branch the parser lacks, but with no
demonstrated path from legal BCC32 5.2 source. Track as latent internal-only; a winedbg
driver forcing the distinguished/`0x40`-linked condition would be needed to establish
source reachability and exact semantic naming.

**Fix direction.** Recognize the `+0x2f` byte after a qualified scope and map
`separator_value` back to the scope-kind (linkage-`0x40` / distinguished-owner). Confirm
exact on-wire placement with a forced producer before finalizing.

---

## Gap 3 — `$b?` operator fallback token  (verdict: **POLICY-EXCLUDED, not a gap**)

**What the compiler emits.** Ghidra database function `mangleEmitOperatorName` at
`0x004718a4` defaults an unmapped opcode to `g_primitiveTypeTokenStrings`; the database
memory at `0x0049b7bf` is the NUL-terminated string `"?"`. After the `$b` prefix, the
fallback wire token is therefore exactly `$b?`.

**What the demangler does.** `operator("?")` returns `None` →
`InvalidOperator { token: "?" }`. Verified: `@Foo@$b?$qv` → `unknown operator token "?"`.

**Assessment.** This is the compiler's defensive fallback for opcodes with no C++
operator, and it is an **explicit exclusion** in the proof manifest
(`tests/bcc32_token_proof_manifest.tsv:154`,
`excluded.invalid_operator_fallback / $b? / ghidra_exclusion`) alongside the other
unreferenced pool bytes `dd` (`:155`) and `??o` (`:156`). Rejecting it is the designed
behavior, not an oversight.

**Fix direction (only if "round-trip anything bcc32 *could* emit" becomes a goal).** Add a
`SymbolName::Operator(Operator::Unknown)` placeholder for the `?` token instead of erroring.

---

## Claim 4 — Virtual-thunk edge encodings  (verdict: **REFUTED as demangler gaps**)

Ghidra database function `mangleEmitVirtualThunk` at `0x00471f08` emits
`@$vc<format+0x31>$<dispatch+0x41><hex08>$<hex0c>$<hex10>$`. Looking only at this leaf
emitter makes both fields appear wider than their real producer domain. The upstream
constructor resolves that ambiguity:

- **Format domain is only 0/1.** At `0x00452a50`,
  `compilerFindOrCreateVirtualThunkSymbol` computes
  `format_version_is_2 = (owner_flags & 0x40) != 0` and stores that boolean in
  `thunk_record->format_version`. Thus the real BCC32 producer emits wire digits only
  `'1'` or `'2'`. The Rust parser accepting exactly those digits is complete. Digit
  `'3'` or higher requires a corrupted or hand-constructed internal record, not another
  BCC32 mangling variant.
- **Signedness is destroyed by the encoder.** At `0x004710a8`,
  `mangleAppendHexInteger` selects one to four uppercase hexadecimal digits from only the
  low 16 bits and has no sign branch. `-4`, `65532`, and any wider integer with low word
  `0xfffc` all encode identically as `FFFC`. Parsing that wire value as the recoverable
  unsigned magnitude `65532` is not incorrect demangling; sign-extension would invent
  information absent from the name. The parser's optional `N` form is a separate
  OWL-compatible lossless-input extension and is not canonical BCC32 output.

All 98 corpus thunks are `@$vc1` with small adjustments, but the conclusion above comes
from producer data flow in the database, not merely corpus absence.

**Disposition.** No widening or sign policy change is justified. Keep the AST value as
the emitted low-u16 magnitude and document that original sign/high bits cannot be
recovered.

---

## Informational — runtime-only special-scope spelling

This behavior is now statically grounded. At `0x00471110`, `mangleEmitScopeChain`
compares against `g_specialScopeIdentifierKind` and substitutes the string pointer
`g_specialScopeSpelling`. Ghidra maps both writable globals in its `DATA` block, but the
static bytes at `0x004b7318` and `0x004b735c` are all zero. Database references include
runtime writes at `0x004264b1` (`FUN_00426484`) and `0x00457a4e` (`FUN_00457848`),
respectively. In PE terms these are zero-filled writable runtime slots; calling them
"BSS" conceptually was reasonable, but `DATA` is the exact Ghidra block name.

Therefore the substitution mechanism is proven, while its eventual spelling is not
recoverable from the static image alone. No corpus name was tied to it, and the demangler
would parse the emitted spelling as an ordinary identifier component. Dynamic
observation would be required to attach special semantics; this is not a confirmed gap.

---

## Disposition and remediation order

**Confirmed reachable demangler gaps: 0.** Of the four first-draft items, claims 1 and 4
are refuted, Gap 3 is a deliberate exclusion, and only Gap 2 is a real unmodeled internal
branch without a demonstrated source path. This matches the project's 24-pass "0
reachable gaps" ledger and the 159-row proof manifest, and is backed by the corpus
round-trip.

If lossless coverage of *internal-only* productions is later pursued, smallest blast radius
first:

1. **Gap 2** — add the `1/3/5` scope-kind separator production, but only after a forced
   producer establishes exact placement and semantics.
2. **Gap 3** — add `Operator::Unknown` for `$b?` only if the explicit rejection policy
   changes.

Gap 2 needs a winedbg-forced producer proof (as prior passes did for `?`, `yf`, `ur`,
`$vsf`, `$xp`, `@$vc`). Verify any implementation via
`cargo test` (`tests/mangling_tokens.rs`, `tests/token_proof_manifest.rs`,
`tests/tribesrebirth_corpus.rs`) plus a per-item fixture.

---

## Appendix — decoded encoder token tables

The functions-only export references these globals by offset but does not contain their
bytes. Dumped from `bcc32.exe` via a PE VA→file-offset walk (reproducible).

### `g_primitiveTypeTokenTable` @ `0x0049b6fc` (indexed by `type->kind`)

```
0x00 "?"   0x07 "i"    0x0e "d"    0x14 "up"       (kind 0x11/0x13 → "?" placeholder)
0x01 "c"   0x08 "ui"   0x0f "g"    0x12 "ur"
0x02 "zc"  0x09 "l"    0x10 "v"    0x18 "??o"      (unreferenced / unreachable)
0x03 "uc"  0x0a "ul"                0x39 "um"      (in the string pool)
0x04 "b"   0x0b "j"                 0x3c "4bool"   (case 0x1a in mangleEmitType)
0x05 "s"   0x0c "uj"
0x06 "us"  0x0d "f"
```

### `g_operatorTokenStrings` @ `0x0049b827` (offset → token; `$b`-prefixed on the wire)

```
+0x00 dd*  +0x1f asg   +0x44 rxor  +0x6c leq   +0x90 coma  +0xaa ind
+0x03 sub  +0x23 lss   +0x49 rand  +0x70 geq   +0x95 arwm  +0xae adr
+0x07 mul  +0x27 gtr   +0x4e ror   +0x74 land  +0x9a inc   +0xb2 not
+0x0b div  +0x2b rplu  +0x52 lsh   +0x79 lor   +0x9e dec   +0xb6 fnc
+0x0f mod  +0x30 rmin  +0x56 rsh   +0x7d call  +0xa2 nwa   +0xba ctr
+0x13 xor  +0x35 rmul  +0x5a rlsh  +0x82 subs  +0xa6 dla   +0xbe dt(r)
+0x17 and  +0x3a rdiv  +0x5f rrsh  +0x87 new   +0x14 or**
+0x1b cmp  +0x3f rmod  +0x64 eql   +0x8b dele
```
Plus `g_operatorToken_add` @ `0x0049b826` = `"add"` (overlaps `+0x00`), and
`g_operatorToken_arow` @ `0x0049b8e9` = `"arow"` (`operator->`). `*`unreferenced fallback
bytes; `**`"or" overlaps the tail of "xor". All 48 productions map onto the parser's
operator table (`parser.rs:1612-1661`) and the ctor/dtor/conversion special names.

### Emitter → parser coverage map

| Encoder production (`functions/…`) | Parser handler (`src/parser.rs`) |
|---|---|
| primitives, `p/r/n/m/up/um/ur`, `a`, `M`, `q`, `y`+`n/f` (`00471580_mangleEmitType`) | `parse_type` `:1020`+ (primitive match `:1132`) |
| calling conv `q`+`c/p/r/f/s` (`004714e0`) | `parse_calling_convention` `:875` |
| params `v`/`e`/`t<idx>`/param-CV (`00471784`) | `parse_argument_list` `:914`, backref `:951`/`:1287` |
| operators `$b<tok>` (`004718a4`) | `operator()` `:1612` |
| special ctor/dtor/new/delete/ind/adr/not/fnc (`00471b68`) | `parse_symbol_name` `:657`+ |
| conversion `$o<type>` (`00471cb8`) | `:691` |
| templates `$t/g/i/j/m` + `%…%` (`00471da0`) | `:576`-`:631` |
| length-name / scope `@` (`00471384`, `00471110`, `00471320`) | `split_scopes` `:486`, `parse_scope_component` `:541` |
| typed descriptor `@$xt$`/`@$xp$` (`00472228`) | `:81`-`:109` |
| virtual thunk `@$vc` (`00471f08`) | `:110`-`:191` |
| static helper `@`+`_$cf$`/exception (`004721e8`) | `:27`-`:34`, `:241`-`:248` |
| shortener (255, 4-digit base-63 digest) (`0047206c`) | `CompilerShortened` `:40`-`:55` |
| **`+0x2f` scope separator `1/3/5` (`00471320:24`)** | **— (unhandled; Gap 2, not source-reachable)** |
| function return CV `$x`/`$w` (`00471580:71-76`) | `parse_type` leading CV on the related/return type (correctly handled) |

**Excluded / non-token pool bytes (documented in the manifest):** `dd`, `??o`, `$b?`,
bare `q` (no convention), and BCC16-only `qi`/`qy`/`qg`.
