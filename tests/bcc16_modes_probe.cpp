void __cdecl cdecl16(int) {}
void __pascal pascal16(int) {}
void __fastcall fastcall16(int) {}
void __far far_function(int) {}
void __interrupt interrupt16() {}

struct M {
  int field;
  int method(char);
};
int M::method(char) { return 0; }
void member_data(int M::*) {}
void member_function(int (M::*)(char)) {}
