# BCC32 full-binary decompilation (de)mangling audit

Date: 2026-07-15

## Scope and evidence

This audit re-checks the parser's mangling-token coverage against a **fresh,
full-binary** Ghidra decompilation of `bcc32.exe` — every one of the 2,555
body-backed functions, not just the ~79 hand-cleaned `mangle*` functions of the
prior pass-1..23 audits.

- Decompilation: `/tmp/bcc32_all_analyzed_decomp_20260716T074709Z/`
  (2,555 functions, 0 Ghidra API decompile failures). Two functions completed
  with serious decompiler warnings: 0x004779d8 (`Bad instruction` / maximum
  restarts) and 0x004794b6 (switch removal / maximum restarts). Caller and
  cross-reference review identifies these as lexer/preprocessor code, not
  mangling code, so neither warning weakens the grammar conclusions below.
- Binary: `reference/bcc32/bcc32.exe`,
  sha256 `69c0ac63…f197f` — **matches** the decompilation's `program.txt`.
- Ground-truth token tables were dumped directly from the binary's DATA section
  (VA 0x0048a000 / file off 0x89400) rather than trusting decompiler output.
- Method: four independent auditors (core type/primitive grammar; operators &
  special names; templates/descriptors/thunks/helpers; uncleaned `FUN_*` +
  whole-binary demangler hunt), each cross-checked by direct binary dumps.
- Machine-checked follow-up:
  `/tmp/bcc32_full_binary_grounding_20260716T074709Z.txt` (17/17 checks) and
  `/tmp/bcc32_demangler_gap_grounding_20260716T074709Z.txt` (48/48 checks).

## Headline

**No new confirmed reachable producer gap.** Every token this `bcc32.exe` emits
for legal Win32 source is recognized by `src/parser.rs`, with correct semantics.
The audit did find two input-closure defects: recursive `parse_type` accepted
bare `e`, and both parser and encoder accepted direct `x`/`w` after kind-14
`up`/`um`. Those non-producer spellings are now rejected; `e` remains accepted
only by `parse_argument_list` as BCC32's variadic terminator. Other candidate
findings reduce to claims refuted with live BCC32 probes, required corpus/legacy
compatibility, or latent branches with no proven reachable input.

## Ground-truth tables dumped from the binary

### Primitive type token table `g_primitiveTypeTokenTable` @0x0049b6fc
`kind→token`: 00`?` 01`c` 02`zc` 03`uc` 04`b` 05`s` 06`us` 07`i` 08`ui` 09`l`
0a`ul` 0b`j` 0c`uj` 0d`f` 0e`d` 0f`g` 10`v` 11`?` 12`ur` 13`?` 14`up` 15`?`
16`?` 17`?` 18`??o`. String base `g_primitiveTypeTokenStrings`=0x0049b7bf;
+0x39=`um`, +0x3c=`4bool`.

Precomposed signed/unsigned tokens (`zc`,`uc`,`us`,`ui`,`ul`,`uj`) are emitted as
single table strings; the parser reconstructs identical bytes via its `z`/`u`
signedness prefix + base letter, and its `z⇒char only` / `u⇒{c,s,i,l,j}`
constraints exactly match the token set. `??o` (table[0x18]) and the `?` slots at
0x11/0x13/0x15-0x17 are unreachable table data — `mangleEmitType` case `0x18`
overrides the table lookup (emits a length-prefixed name or `0`), so `??o` is
never emitted.

### `mangleEmitType` @0x00471580 switch (verified case-by-case vs `parse_type`)
0x11 `p`/`r` (kind11) +cv · 0x13 `n`/`m` (kind13) +cv · 0x14 `up`/`um` (kind14) ·
0x15 `a<dim>$` array · 0x16 `q<cc><params>$[x][w]<ret>` function ·
0x17/0x18 length-prefixed name (0x18 else `0`) · 0x19 `M<class>[x][w]<type>`
member ptr · 0x1a `4bool` · 0x1b `y`+`f`/`n` closure · default = table token.
All map consistently to the parser.

### Operator mnemonic blob `g_operatorTokenStrings` @0x0049b826
`add sub mul div mod xor and cmp asg lss gtr rplu rmin rmul rdiv rmod rxor rand
ror lsh rsh rlsh rrsh eql neq leq geq land lor call subs new dele coma arwm inc
dec nwa dla ind adr not fnc ctr dtr arow`. Opcode→token dispatch resolved from
both `mangleEmitOperatorName` (0x004718a4) and `mangleEmitSpecialOperatorName`
(0x00471b68) jump tables. The blob contains 44 standalone ordinary operator
spellings plus `ctr`/`dtr`; the parser recognizes all 44 and also recognizes
plain `or`, whose bytes are supplied by the overlap described below. `ctr`/`dtr`
are handled separately as `$bctr`/`$bdtr`. Plain `or`
(BitOr) is produced via Borland's string-overlap trick (the `or` tail of
`xor`/`lor`/`ror`), so its absence as a standalone string is expected — the
parser's `or` entry is correct. **Operator table matches exactly, both directions.**

### Symbol-level special prefixes (only these exist in the binary)
`@$xt$` / `@$xp$` (typed descriptors), `@$vc`+version (virtual thunks),
`@$cf$` (template-static data helper), `$vsn` / `$vsf` (anon vtable slots),
`$j`, `$b…`, `$o…`, `$bctr`/`$bdtr`, `$q`/`$xq`/`$wq`. Exception-helper tags
(`createExceptionHelperIdentifier` @0x00443b7c) are exactly
`{Catch, ECT, FL, CH, DC, TL}` with LSD-first base-26 serials. All modeled.

## Candidate findings and adjudication

| # | Candidate | Verdict | Basis |
|---|-----------|---------|-------|
| A | Function-type kind 0x16 trailing `x`/`w` misattributed to return type; `Type::Function` lacks `qualifiers` | **NOT A GAP** | Reproduces DEMANGLER_GAP_REPORT_20260715 Claim 1, refuted with live probes: member-fn CV rides the member-pointer (case 0x19, `@takes_const$qM1Cxqv$v`); the 0x16 trailing byte IS the return type's CV (`@takes_const_return$qpqv$xi`). Parser interpretation is faithful. |
| B | Parser accepts decoder-only `y`, `i`, and `g` forms | **NOT A BCC32 GAP (by design)** | Both BCC32 convention emitters (0x004714e0, via 0x00471ce0) emit only `c/p/r/f/s`. `y`/`i` are BCC16/TDUMP demangler-side convention tokens; `g` is the decoder-only save-registers modifier, not a calling convention. They remain an explicitly bounded compatibility superset. |
| C1 | Recursive `parse_type` accepts bare `e` (Ellipsis) | **CONFIRMED INPUT-CLOSURE DEFECT; FIXED** | BCC32 emits `e` only as the variadic argument-list terminator. The old parser could construct `PrimitiveType::Ellipsis` in descriptors, returns, or pointees, but `encode` must reject that AST. `parse_type` now rejects it, with focused negative regressions and positive variadic-list controls. |
| C2 | Parser accepts direct cv after kind-14 `up`/`um` | **CONFIRMED INPUT-CLOSURE DEFECT; FIXED** | Ghidra `mangleEmitType` case 0x14 writes only `up`/`um` and recurses; unlike cases 0x11/0x13, it has no `x`/`w` writes. Parser and encoder now reject a directly qualified kind-14 child. A nested kind-11/13 child may still emit its own qualifiers. The initially cited `@TMenu@DeepCopy$qm5TMenumx5TMenuii` is retained as a focused corpus regression but correctly classified as kind-13 `m`/`mx`, not kind-14. |
| D | Thunk CC letter is `'A'+dispatch_kind`; parser accepts only `B–F` | **LATENT, NOT CONFIRMED** | `dispatch_kind = type->calling_convention` (1–5) → `B–F`, all handled. `'A'`/`'G'`/`'H'` require a virtual member fn with a CC `mangleEmitCallingConvention` doesn't even emit — no proven reachable input. Same class as the documented `1/3/5` separator latent branch. |
| E | Thunk hex fields accept a phantom `N`; negatives emitted as 16-bit two's-complement | **NOT A GAP** | `mangleAppendHexInteger` (0x004710a8) irreversibly emits unsigned low-16-bit hex (sign lost by the compiler). The `N<magnitude>` form the parser also accepts is the documented OWL-library-compatible extension — 23 real OWL thunks in the TribesRebirth corpus use it and round-trip via `reemit_lossless()`. |
| F | Diagnostic type pretty-printer knows 16-bit `far16`/`_seg`/segment-register pointers the mangler grammar lacks | **NOT A GAP** | These live only in bcc32's readable-type printer (VA ~0x004702d4), a diagnostic path directionally opposite to mangling; they are never encoded in Win32 mangled linker names. |

## Structural confirmations (no change needed)

- **No mangled-name demangler was found in the full bcc32 binary.** All located
  references to the mangling-token tables are emit-side `mangle*` functions.
  The only located "reverse" facility is a recursive
  type-node → readable-text pretty-printer for diagnostics (parallel readable
  table at VA 0x0049b4d4), which does not consume mangled strings.
- **The uncleaned `FUN_*` functions adjacent to the mangler**
  (0x004722dc, 0x00472490, 0x00472528, 0x0047273c, 0x004728d0, 0x00472928,
  0x00472a3c, 0x00472c64) are compiler front-end / codegen: recursive
  type/expression-tree clone routines, parameter-list merge/validation, source
  brace-matching, and a function-definition entry. None emit or consume mangled
  bytes.
- **The two warning-bearing decompilations are outside the mangler.** Function
  0x004779d8 is a scanner/lexer token-fetch path. Function 0x004794b6 is reached
  from 0x00479043, which parses preprocessor constructs including `defined`,
  macro parameters, and internal 0xfb-0xff sentinels. Their machine code and
  callers were reviewed instead of treating warning-bearing C as authoritative.
- Template argument kinds: the compiler distinguishes up to 56 internal value
  kinds but emits only `t/i/j/g/m`; every other kind emits a bare `$`, which the
  parser reads as `UnsupportedCompilerValue{compiler_kind: None}` — correct,
  because the compiler never writes the kind number.
- `$i` uses signed-32 decimal (`runtimeUnsignedToAscii` with the base-10 sign
  branch); `$j` is the destructive unsigned-64 writer (empty⇒0, trailing zeros
  lost). Both match the parser's `is_canonical_signed` / `is_canonical_wide` and
  `WideIntegralValue` provenance exactly.

## Optional, non-blocking hardening ideas

These are future evidence-triggered compatibility notes, not current grammar
changes:

- Thunk CC letter (finding D): if OWL/other-tool thunks with letters outside
  `B–F` are ever observed, add a separate raw/compatible dispatch-kind
  representation. Do not coerce an unknown letter into an existing semantic
  `CallingConvention` merely by subtracting `'A'`.

## Validation status

The parser was hardened to reject bare type-level `e`; no AST or producer-side
encoder grammar change was required. Direct `x`/`w` after kind-14 `up`/`um` is
now rejected in both parsing and semantic encoding; a real kind-13 `m`/`mx`
const-reference corpus name has a focused exact and JSON regression. The
overly narrow Ghidra label at 0x004dd45c was persisted as
`g_sharedTextScratchBuffer`; the fresh export contains the new name in 45
functions and no occurrence of the former linker-specific name. The
`cargo test --all-targets`, corpus round-trip (89,159 names), and live BCC32/Wine
conformance suites remain the authority. This report independently reconfirms
the producer coverage of the pass-22 clean-convergence certificate against the
full binary while recording the stricter parser boundary.
