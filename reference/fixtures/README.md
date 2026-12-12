# Fixed Borland binary fixtures

`bidsi.lib` is the exact Borland BIDS import library used by the historical
TDUMP differential audit and by the direct OMF regression.

- Size: 104,960 bytes
- SHA-256: `027a4eec0098258bd9f8f0c36aa3dcbba933d3ad96da0f5ee3134499cdb4dd96`
- Direct OMF records containing names: 594
- IMPDEF records: 363
- Unique decorated names: 488

All 488 decorated names parse and survive AST to JSON to AST to lossless
semantic re-emission. The Rust renderer preserves 325 encoded `@0` import
discriminators as `[borland#0]`, which TDUMP hides. After explicitly projecting
only that marker away, TDUMP agrees on 287 of the 363 paired IMPDEF spellings.
Its 76 differences comprise 73 references incorrectly rendered as pointers and
three cursor/argument errors. The ordered mismatch ledger is locked by SHA-256
`22a11effb48ee3d7a383938ac9c41be4b35efac18e5f7ca667002a6affb0a9bc`.

The ordinary test suite reads the library directly and treats BCC32 spellings
as authoritative. The TDUMP comparison is retained as an explicitly ignored
historical test; run it with:

```text
cargo test --test borland_reference_tools \
  historical_bidsi_tdump_differential_is_reproducible -- --ignored --nocapture
```
