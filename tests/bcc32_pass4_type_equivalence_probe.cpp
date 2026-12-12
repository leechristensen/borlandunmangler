// BCC32 5.2 proof for canonical type equivalence and back-reference selection.
// Compile with: bcc32 -c -RT -v bcc32_pass4_type_equivalence_probe.cpp

typedef signed int SignedInt;
typedef int PlainInt;

void signed_alias_ptrs(SignedInt *, PlainInt *) {}
