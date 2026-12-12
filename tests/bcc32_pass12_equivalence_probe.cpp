typedef void (*EmptyParens)();
typedef void (*ExplicitVoid)(void);
typedef void (*EllipsisOnly)(...);

void empty_vs_void(EmptyParens, ExplicitVoid) {}
void empty_repeat(EmptyParens, EmptyParens) {}
void empty_vs_ellipsis(EmptyParens, EllipsisOnly) {}

struct Owner {};
typedef void (Owner::*MemberEmpty)();
typedef void (Owner::*MemberVoid)(void);
void member_empty_vs_void(MemberEmpty, MemberVoid) {}

extern "C" void c_unprototyped();
extern "C" void c_void(void);
typedef void (*CUnprototyped)();
typedef void (*CVoid)(void);
void c_linkage_empty_vs_void(CUnprototyped, CVoid) {}
