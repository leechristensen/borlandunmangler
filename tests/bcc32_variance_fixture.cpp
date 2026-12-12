struct C {
    int field;
    int method(short) const volatile;
};

int C::method(short) const volatile { return 0; }

void primitives(
    char, signed char, unsigned char,
    short, unsigned short, int, unsigned int,
    long, unsigned long, __int64, unsigned __int64,
    float, double, long double, wchar_t, bool) {}

void indirections(
    int *, const int *, int * const,
    int &, int C::*, int (C::*)(short) const volatile,
    int (*)[7], int (*)(double, ...)) {}

void __cdecl cc_cdecl(int) {}
void __pascal cc_pascal(int) {}
void __fastcall cc_fastcall(int) {}
void __fortran cc_fortran(int) {}
void __stdcall cc_stdcall(int) {}
template <class T, int N> struct Args {};
Args<int, -7> template_arguments;
void takes_args(Args<int, -7>) {}
template <int N> struct SignedBoundary {};
template <unsigned int N> struct UnsignedBoundary {};
void takes_signed_min(SignedBoundary<-2147483647 - 1>) {}
void takes_signed_max(SignedBoundary<2147483647>) {}
void takes_unsigned_max(UnsignedBoundary<4294967295U>) {}
