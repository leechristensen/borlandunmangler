// Controlled BCC32 5.2 source for third cleaned-Ghidra audit regressions.
// Compile with: bcc32 -c -RT -v -i250 bcc32_pass3_probe.cpp

template<class X> struct TAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA { static int value; };
template<class X> int TAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA<X>::value = 0;
int use_exact_251() { return TAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA<int>::value; }

struct C { int member; int method(int) const; };
int C::method(int) const { return 0; }

template <class T> struct TypeArg { static int value; };
template <class T> int TypeArg<T>::value = 1;

int *a = &TypeArg<const int>::value;
int *b = &TypeArg<volatile int>::value;
int *c = &TypeArg<const volatile int>::value;
int *d = &TypeArg<int * const>::value;
int *e = &TypeArg<const int *>::value;

void parameter_cv(int * const, const int *) {}
void member_cv(int C::*, int (C::*)(int) const) {}

struct Foo {};
void qualified_first(const Foo, Foo) {}
void pointer_cv_first(Foo * const, Foo *) {}
void bool_repeat(bool, bool) {}
void bool_qualified(bool, const bool) {}

int exception_helpers(int selector) {
    try {
        if (selector) throw selector;
    } catch (int value) {
        return value;
    } catch (...) {
        return -1;
    }
    return 0;
}
