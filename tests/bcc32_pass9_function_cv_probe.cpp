typedef void (*PlainPointerParameter)(int *);
typedef void (*ConstPointerParameter)(int * const);
typedef void (*VolatilePointerParameter)(int * volatile);
typedef void (*CvPointerParameter)(int * const volatile);

void plain_then_const(PlainPointerParameter, ConstPointerParameter) {}
void const_then_plain(ConstPointerParameter, PlainPointerParameter) {}
void all_parameter_cv(PlainPointerParameter, ConstPointerParameter,
                      VolatilePointerParameter, CvPointerParameter) {}

typedef void (*ConstPointeeParameter)(const int *);
void top_const_vs_pointee(ConstPointerParameter, ConstPointeeParameter) {}
