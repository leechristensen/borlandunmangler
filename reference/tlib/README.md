# TLIB reference executable

`tlib.exe` is Borland TLIB 4.00, the exact librarian used to generate the
real-library OMF controls cited by the audit reports.

- Size: 61,440 bytes
- SHA-256: `4b428febcbc461d8d873e5454635580b644ad930c095cf9d0cb853105fbdd691`

`tests/borland_reference_tools.rs` compiles two controlled sources with the
vendored BCC32, builds a two-module `/P32` archive with this executable, and
passes its bytes directly through the Rust OMF reader. Set `BORLAND_WINE` to
select a non-default Wine executable.
