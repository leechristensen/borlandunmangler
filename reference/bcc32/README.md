# BCC32 reference binary

`bcc32.exe` is the exact Borland C++ 5.2 Win32 compiler analyzed by the Ghidra
database and executed by the live conformance suite.

```text
sha256  69c0ac63d34cdf9c73566d81e92189c68ca17923bd890197c8a80bdd7b6f197f
size    700416 bytes
```

`tests/bcc32_source_conformance.rs` uses this copy by default. Set
`BORLAND_BCC32` to test another binary; address-sensitive WineDbg proofs retain
their byte guards and will fail rather than run against an incompatible build.

The cleaned persistent Ghidra project for this binary is tracked at
`analysis/bcc32-ghidra/`. Recovery and grounding scripts remain in
`analysis/ghidra/`.
