// Controlled BCC32 5.2 source for gaps reopened by the second whole-mangler
// audit. The Rust conformance test compiles this file; expected names must
// always come from the resulting OMF object, never from a demangler fallback.

void only_varargs(...) {}
typedef int (*OnlyVarargsPointer)(...);
void takes_only_varargs(OnlyVarargsPointer callback) { (void)callback; }

namespace UpperCaseProbe {
int FOO = 1;
void BAR() {}
struct TYPE {
    static int DATA;
    void METHOD() {}
};
int TYPE::DATA = 2;
}

void signed_types(signed int, signed short, signed long, signed __int64,
                  signed char, unsigned char, unsigned short, unsigned int,
                  unsigned long, unsigned __int64) {}

typedef int (__pascal *PascalPointer)(int);
typedef int (__cdecl *CdeclPointer)(int);
void takes_pascal(PascalPointer callback) { (void)callback; }
void takes_cdecl(CdeclPointer callback) { (void)callback; }
void force_pascal_descriptor(PascalPointer callback) {
    try { throw callback; }
    catch (PascalPointer) {}
}

int global_value;
template <int *Pointer> struct GlobalArg { static int value; };
template <int *Pointer> int GlobalArg<Pointer>::value = 1;
void takes_global_arg(GlobalArg<&global_value>) {}

template <__int64 Value> struct I64Arg {};
void takes_i64_arg(I64Arg<7>) {}

namespace MemberProbe {
struct Owner { int member; };
template <int Owner::*Pointer> struct MemberArg { static int value; };
template <int Owner::*Pointer> int MemberArg<Pointer>::value = 1;
int use_member_address() { return MemberArg<&Owner::member>::value; }
}

struct Callable {
    void operator()() {
        class Local {
        public:
            virtual ~Local() {}
            virtual void method() {}
        };
        static Local local;
        local.method();
    }
};
void use_callable() { Callable callable; callable(); }
