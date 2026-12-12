// Controlled BCC32 5.2 source for the `yn` closure-type regression names in
// mangling_tokens.rs. Compile with BCC32 and extract PUBDEF names from the OBJ.
typedef void __fastcall (__closure *TClosure)(int);
typedef int __fastcall (__closure *TReturningClosure)(char *);

void takes_closure(TClosure callback) {}
void takes_returning_closure(TReturningClosure callback) {}

struct Holder {
    TClosure callback;
    void set(TClosure value) { callback = value; }
};
