# borlandunmangler

`borlandunmangler` parses Borland C++ decorated names into a typed semantic Rust AST. Rendering and lossless re-encoding are separate operations, available through `render` and `encode`.

```rust
let symbol = borlandunmangler::parse("@outer@Base@run$qie")?;
assert_eq!(symbol.to_string(), "outer::Base::run(int,...)");
println!("{}", serde_json::to_string_pretty(&symbol)?);
# Ok::<(), Box<dyn std::error::Error>>(())
```

The CLI accepts arguments or newline-delimited standard input:

```text
borlandunmangler '@outer@Base@run$qie'
borlandunmangler --json '@outer@Base@run$qie'
```

`--ilink-map` prints the spelling ilink32 and tlink32 write into MAP files
instead of the correct rendering. Their demangler skips the one mangled byte
that follows a length-prefixed type name containing `@` (a qualified or
template name), so `...Net@PacketStreamp9BitStream` reads
`Net::PacketStream*,BitStream` (a `p` loses its pointer, `u` its `unsigned`, `r`
its reference, a lone `i` vanishes, and a `t<n>` repeat copies the damaged
spelling). The map also writes `const T*` for `T* const`, names a constructor
or destructor by the text after the last `::` of its class
(`Box<A::B>::~B>`), and omits a leading global `::`. Checked against the
rebuilt Starsiege image: 934 names differ from the correct rendering and all
match the map, with none of the names whose correct spelling is in the map
changed (`tests/fixtures_ilink_map_pairs.tsv`). Not modelled: names ilink32
derails on and prints with a `...` (about 190 of 12,400 map lines).
With `--json` it adds `ilink_map_rendered`; normal output is unchanged.

JSON output is a schema-versioned object containing `ast`, `rendered`, and, for
functions, a `function` summary plus a return-type-free `c_declarator`. The
summary exposes `explicit_parameter_count`, `is_variadic`, `implicit_this`, and
evidence-qualified scope classifications. Ordinary scope components remain
`unknown`; only constructor/destructor encodings and member CV qualifiers prove
the final component is a class.

Borland's ordinary function mangling omits the return type, so output does not
invent one and never generates a C function definition. Consumers with
independently recovered return-type information can combine it with the
bodyless `c_declarator.text` fragment.

Generated identifiers include a semantic digest to prevent collisions after
flattening C++ names. Recursive declarator rendering handles pointer, array, and
function precedence; unavoidable C++-to-C conversions are listed in
`c_declarator.lowerings`. `--ast-json` emits only the unversioned semantic AST.

Cargo features, both on by default: `c-declarator` (the `c_declarator` function;
it needs `sha2` for the identifier digest) and `corpus-tools` (the `build_corpus`
and `validate_corpus` binaries; `sha2` and `zstd`). A consumer that only parses,
renders or summarises can depend on the crate with `default-features = false`
and links neither; `DemangledOutput.c_declarator` is then always absent.

See [JSON_OUTPUT.md](JSON_OUTPUT.md) for the complete schema-version-19 contract,
field-presence rules, template examples, and compatibility behavior.

BCC32's destructive `$j` wide-integral writer is modeled without pretending its
output is injective. Producer-known ASTs retain the raw `u64`;
parsed ASTs retain canonical emitted digits with explicit unknown-raw
provenance. Raw `1`, `10`, and `100` all emit `1`, while zero emits no digits.

Template-static/exception helpers are complete structured prefix wrappers
around exactly one ordinary data or function entity. This preserves
the function signatures passed by BCC32's exception backend through rendering,
JSON, C summaries, and semantic re-encoding. The producer-known empty-prefix
backend wrapper remains provenance-neutral for byte-only `@@...` parsing.

`shorten_bcc32` is the checked source-domain helper and returns an error for
non-ASCII or embedded-NUL strings. `shorten_bcc32_bytes` reproduces the
compiler's underlying C-string routine: the first NUL terminates the spelling,
and every preceding nonzero byte may contribute to the four-byte digest.

Downstream legacy-name emission is a separate operation because BCC32 selects
raw versus encoded spellings and writes textual or OMF record bytes using
symbol flags, classes, compiler options, and sentinel identities that are not
part of a mangled name. `emit_bcc32_linker_name` accepts that explicit context
and returns either textual bytes or a one-byte-length-prefixed OMF name. It
models the recovered 255-byte raw truncation, decorator adjustment, alternate
parameter-node aliases, class-4 address labels, and the distinct textual
flag-`0x4000` marker that can produce 256 output bytes.
Recoverable raw identifier, function/data shape, and calling convention must
agree with the structured symbol; alternate aliases also count explicitly
modeled hidden flag-`0x80` parameter nodes.

## Provenance

The implementation uses the vendored BCC32 5.2 as the authoritative encoder.
The exact TDUMP 5.0.13.1 executable used by the historical decoder analysis is
also vendored at `reference/tdump/tdump.exe`; it is retained as a comparison
oracle, but its decoder bugs are not part of the AST semantics. The compiler
and dumper were independently analyzed in fresh Ghidra 12.1 projects.

The cleaned databases are tracked at `analysis/bcc32-ghidra/project.gpr` and
`analysis/tdump-ghidra/project.gpr`. Java scripts under `analysis/ghidra`
reproduce the compiler and historical dumper analysis. Run
`VerifyTdumpDatabase.java` headlessly to assert the TDUMP hash and key function
labels. TDUMP evidence remains historical documentation and is not a test
oracle.

The exact TLIB 4.00 librarian is tracked at `reference/tlib/tlib.exe`. A live
test compiles controlled BCC32 objects, creates a real two-module `/P32`
archive, and feeds it directly to the native OMF reader. The fixed
`reference/fixtures/bidsi.lib` import library preserves the historical
differential input without a machine-local Borland installation.

## Validation

The fixtures are compiled with the supplied Borland C++ 5.2 compiler. A native
Rust OMF reader extracts PUBDEF, EXTDEF, COMDEF, local-definition, and compact
external-definition names directly from `.obj` and `.lib` files. No TDUMP
process or output participates in semantic conformance tests. Its BIDS
differential is an explicitly ignored historical reproducibility test.

The OMF reader requires a recognized, complete module or library envelope.
LNAMES/LLNAMES updates are transactional, so a truncated record cannot supply
names to later indexed records. BCC32's observed non-balancing checksum bytes
remain accepted; checksum tolerance does not make unknown record kinds valid.

### TribesRebirth full corpus

`reference/tribesrebirth` uses only `.obj` and `.lib` inputs from the
TribesRebirth checkout, including compiler/runtime libraries copied into its
build image. The inventory contains 1,118 paths relative to that checkout,
representing 970 unique binary files (148 byte-identical duplicates).
[TribesRebirth source repository](https://github.com/leechristensen/TribesRebirth/)

From the Borland unmangler checkout, clone TribesRebirth or use an existing
checkout in the first `build_corpus` argument. Rebuild and validate the corpus
directly from the available OMF files.

```sh
git clone https://github.com/leechristensen/TribesRebirth/ ../TribesRebirth
cargo run --bin build_corpus -- \
  ../TribesRebirth \
  reference/tribesrebirth
cargo run --bin validate_corpus -- \
  reference/tribesrebirth/corpus.jsonl.zst \
  reference/tribesrebirth/validation.json
```

`build_corpus` writes a deterministic zstd-compressed JSONL corpus.
`validate_corpus` accepts either plain `.jsonl` or `.jsonl.zst` and streams
decompression without creating an expanded temporary file. The checked-in
corpus test also streams the compressed file and verifies the decompressed
SHA-256 is
`c22177d9eecaabc791d98fc30000a4af9f7b15061e140c30ca400f420b63550c`.

The checked-in direct corpus contains 89,159 unique printable Borland-decorated
names. Every name passes the provenance-aware `parse_bcc32_object_symbol` path
or, for the 62 independently identified frontend-truncated entries, the
explicit `preserve_bcc32_frontend_truncated` assertion, and survives a JSON AST
round trip. Neither ordinary `parse` nor object-container provenance infers
frontend truncation merely from a 251-byte prefix. Canonical BCC32
semantic encoding is exact for 89,021 names; 23 OWL-library thunks use the
compatible `N<magnitude>` spelling and are losslessly re-emitted through the
separate semantic `reemit_lossless()` API; 53 final-shortened and 62
frontend-truncated names have explicit irreversible variants. No semantic path
consults an original input spelling.

`cargo test --all-targets` audits this complete corpus on every test run.

### Live BCC32 source proof

`tests/bcc32_source_conformance.rs` builds the controlled token probes with the
supplied BCC32 5.2 executable, extracts decorated names directly from each OBJ,
and verifies mangled name -> AST -> JSON -> AST -> canonical mangled name.

```text
BORLAND_BCC32=/path/to/bcc32.exe cargo test --test bcc32_source_conformance -- --nocapture
```

The checked-in production matrix is documented in
`analysis/BCC32_SOURCE_TOKEN_PROOFS.md`. Reachable tokens require compiler-built
source proof; internal-only productions are explicitly identified and retain
instruction-level Ghidra proof.
