typedef signed int SignedInt;
typedef int PlainInt;

struct Owner {
    int field;
};

typedef SignedInt Owner::*SignedMember;
typedef PlainInt Owner::*PlainMember;
void member_signed_alias(SignedMember, PlainMember) {}

typedef void (Owner::*PlainMethod)(int *);
typedef void (Owner::*CvParamMethod)(int * const);
void member_function_param_cv(PlainMethod, CvParamMethod) {}

typedef void __fastcall (__closure *ClosurePlain)(int *);
typedef void __fastcall (__closure *ClosureCvParam)(int * const);
typedef SignedInt __fastcall (__closure *ClosureSignedReturn)(int);
typedef PlainInt __fastcall (__closure *ClosurePlainReturn)(int);
void closure_param_cv(ClosurePlain, ClosureCvParam) {}
void closure_signed_return(ClosureSignedReturn, ClosurePlainReturn) {}
