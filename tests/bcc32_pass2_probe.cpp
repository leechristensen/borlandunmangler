// Controlled BCC32 5.2 source for second cleaned-Ghidra audit regressions.
// Compile with: bcc32 -c -RT -v bcc32_pass2_probe.cpp

namespace NS { struct X {}; }

template <class T> struct Inner {};

template <class T> struct Outer {
    static int value;
};

template <class T> int Outer<T>::value = 1;

int *force_nested_template = &Outer< Inner<NS::X>* >::value;

int __CreateEasyWin() { return 1; }
int _ReservedUpper() { return 2; }

