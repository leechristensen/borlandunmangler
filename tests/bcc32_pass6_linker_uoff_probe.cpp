extern "C" int __cdecl cdecl_zero(void) { return 0; }
extern "C" int __cdecl cdecl_two(int a, int b) { return a + b; }
extern "C" int __stdcall stdcall_zero(void) { return 0; }
extern "C" int __stdcall stdcall_two(int a, int b) { return a + b; }
extern "C" int __fastcall fastcall_zero(void) { return 0; }
extern "C" int __fastcall fastcall_two(int a, int b) { return a + b; }
extern "C" int __pascal pascal_zero(void) { return 0; }
extern "C" int __pascal pascal_two(int a, int b) { return a + b; }
extern "C" int c_data = 1;
