# BCC32 source-to-OMF mangling proof matrix

The integration test `tests/bcc32_source_conformance.rs` compiles controlled
C++ with BCC32 5.2 under Wine, extracts names from each OBJ with this crate's
direct OMF reader, and checks `tests/bcc32_token_expectations.txt`. Every
expected name is then parsed, serialized through JSON, deserialized, and
semantically encoded byte-for-byte. No step reads `original_encoding`.

The exact BCC32 5.2 executable used for the recovered addresses is tracked at
`reference/bcc32/bcc32.exe`. Set `BORLAND_BCC32` and optionally `BORLAND_WINE`
to override the bundled compiler and Wine executable. The test reports a skip
only when no compiler is available; the project validation machine runs it live.

| Production | Controlled source proof |
| --- | --- |
| `c zc uc s us i ui l ul j uj f d g b`, named `bool` | `bcc32_variance_fixture.cpp::primitives` |
| empty `v`, fixed lists, nonempty `e`, ellipsis-only `ve` | `bcc32_generated_names_probe.cpp`, `fixture.cpp`, `bcc32_second_audit_probe.cpp` |
| `e` is not a recursive type token | Natural `bcc32_pass5_parser_probe.cpp::only_varargs` emits `@only_varargs$qve`; full-binary grounding finds the sole `mangleAppendByte(0x65)` in `mangleEmitParameterTypes` 0x00471784, while Rust rejects descriptor/return/pointee placements. |
| kind-0x14 ignores direct CV bits | `descriptor_up_cv_bits_ignored.cmd` and `descriptor_um_cv_bits_ignored.cmd` run unmodified BCC32 with low CV bits set and still capture `@$xt$upi` / `@$xt$umi`, proving no `x`/`w` product. |
| `x w`, `p r M`, arrays and nested functions | `bcc32_variance_fixture.cpp::method/indirections` |
| every back-reference index `t1`–`t9`, `ta`–`tz` | `bcc32_every_backref_probe.cpp::every_backref_index` |
| cdecl, implicit Pascal, forced typed-descriptor `qp`, fastcall `qr`, Fortran `qf`, stdcall `qs` | `bcc32_variance_fixture.cpp`, exception path in `bcc32_second_audit_probe.cpp` |
| every operator token including `fnc`, conversion, ctor and dtor | `bcc32_operator_probe.cpp`, `bcc32_second_audit_probe.cpp` |
| `$t`, signed `$i`, `$j`, `$g`, namespaced `$m` | `bcc32_variance_fixture.cpp`, `bcc32_second_audit_probe.cpp` |
| `$i` signed boundaries and unsigned `0xffffffff` rendered as `-1` | `bcc32_variance_fixture.cpp` boundary functions |
| descriptors, template-static helpers, discriminators and local classes | `bcc32_generated_names_probe.cpp`, `bcc32_second_audit_probe.cpp` |
| `yn` closure wrapping nested fastcall function pointers | `bcc32_closure_probe.cpp` |
| uppercase identifiers versus Pascal whole-name uppercasing | `bcc32_second_audit_probe.cpp`, `bcc32_variance_fixture.cpp` |
| canonical CV/modifier order, array and integral decimal formatting | `bcc32_pass4_parser_probe.cpp` |
| signed-int alias repeated-type selection (`$qpit1`) | `bcc32_pass4_type_equivalence_probe.cpp` |
| RTTI-disabled empty generated slots and `$vsn` | `bcc32_pass4_rtti_off_probe.cpp` compiled with `-RT-` |

### Reproduce the strictness proofs

The live test discovers the supplied BCC32 5.2 binary, compiles the natural
ellipsis source, runs both WineDbg command files against the unmodified compiler,
extracts the emitted names, and checks Rust parse/JSON/encode behavior:

```sh
cargo test --test bcc32_source_conformance -- --nocapture
```

Expected compiler products relevant to the strictness fixes are:

```text
bcc32_pass5_parser_probe.cpp                 -> @only_varargs$qve
descriptor_up_cv_bits_ignored.cmd (CV=0x03) -> @$xt$upi
descriptor_um_cv_bits_ignored.cmd (CV=0x83) -> @$xt$umi
```

The corresponding Rust negative tests reject type-level `e`, `upx`/`upw`, and
`umx`/`umw` spellings, while the executable inventory requires all three
non-products/exclusions to remain recorded:

```sh
cargo test --test pass4_regressions
cargo test --test token_proof_manifest
```

Some recovered productions are not constructible from legal BCC32 Win32 C++
source. They are exercised inside BCC32 at their cleaned-Ghidra producers with
version-guarded WineDbg command files instead of being mislabeled as ordinary
source-generated names:

- `?` is provenance-neutral: `mangleEmitType` `0x00471580` emits it for both a
  null type pointer and a non-null kind-zero node through primitive table index 0;
- `yf` requires an internal far closure node not produced by the Win32 frontend;
  `tests/winedbg/closure_yf.cmd` changes only the near/far discriminator at
  `0x00471741` on a natural closure carrier and captures exact BCC32 output;
- `up`/`um` are the recursive pointer/reference spellings of internal kind
  `0x14`; terminal `ur` is primitive-table kind `0x12`. The Win32 frontend
  does not produce these internal forms from legal source;
  `tests/bcc32_source_conformance.rs` executes the real BCC32 descriptor/type
  emitters on scratch or temporarily substituted nodes and proves `?`, `ur`,
  `xur`, `wur`, `xwur`, `n`, `m`, `up`, `um`, `0`, and kind-`0x1a` `4bool`;
- `$vsf` is selected by the cleaned far-virtual-table list branch in
  `compilerEmitVirtualTableEntries` (`0x00450814`) and is present in the direct
  corpus, but BCC32 5.2 rejects attempted `-Vf` source options. `$vsn` has live
  `-RT-` source proof;
- `$b?` is the invalid-operator-node fallback, operator-table `dd` is
  unreferenced data, `??o` is unreachable primitive-table data, and a bare
  convention helper `q` requires an invalid convention field. They are
  explicitly rejected rather than exposed as semantic tokens;
- `tests/winedbg/virtual_thunk_vc.cmd` executes unmodified
  `mangleEmitVirtualThunk` (`0x00471f08`) and proves both format versions and
  every BCC32 dispatch letter `B`–`F`; `descriptor_xp.cmd` similarly executes
  the real published-descriptor producer;
- `unsupported_template_value.cmd` proves that an otherwise valid non-type
  binding with producer kind 4 emits the bare argument separator `$` at
  `mangleEmitTemplateArguments` (`0x00471da0`);
- BCC16-only `qi`, `qy`, and `qg` convention branches remain in the separate
  BCC16 source probes.

`tests/bcc32_token_proof_manifest.tsv` is the authoritative 162-row inventory.
`tests/token_proof_manifest.rs` fails if a BCC32-allowed row lacks a live
source/OMF or real-producer WineDbg assertion, if an artifact disappears, or
if an exclusion lacks its cleaned-Ghidra producer and bounded reason. Ghidra
remains the ground truth for rejecting combinations the compiler's node graph
cannot construct.
