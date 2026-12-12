# TDUMP reference executable

`tdump.exe` is Borland TDUMP 5.0.13.1, the exact binary used for the historical
decoder analysis in this repository.

- Size: 184,320 bytes
- SHA-256: `df89eadcfe5614973c8121bfc1b83afab2e8b55fb4be18aee668a8bcb4112c35`
- Format: 32-bit Intel PE console executable using Borland's 32RTM extender
- Cleaned Ghidra project: `analysis/tdump-ghidra/project.gpr`

TDUMP is included to make the instruction-level evidence and historical corpus
audit reproducible. It is not the encoder authority and is deliberately not a
test oracle: its decoder predates BCC32 5.2 behavior and has confirmed input
truncation, qualified-name cursor, and unsupported-token defects. BCC32-produced
OMF symbols remain the source of truth for Rust conformance tests.

The historical inclusion audit defaults to this copy:

```text
perl analysis/tdump_symbol_audit.pl OUTPUT TRIBESREBIRTH_DIR RELATIVE_OBJ_OR_LIB
```

Set `BORLAND_TDUMP` to audit with another executable explicitly. Verify the
tracked database and the four principal demangler labels with:

```text
/path/to/ghidra/support/analyzeHeadless analysis/tdump-ghidra project \
  -process tdump.exe -readOnly -noanalysis \
  -scriptPath analysis/ghidra -postScript VerifyTdumpDatabase.java
```
