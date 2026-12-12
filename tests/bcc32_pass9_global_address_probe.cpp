int ga_array[8];
template <int *Pointer> struct GlobalPointerArg {};

void repeated_offsets(GlobalPointerArg<&ga_array[0]>,
                      GlobalPointerArg<&ga_array[1]>,
                      GlobalPointerArg<ga_array + 1>) {}

namespace FirstAddressScope { int duplicated; }
namespace SecondAddressScope { int duplicated; }
template <int *Pointer> struct ScopedGlobalPointerArg {};

void repeated_scoped(
    ScopedGlobalPointerArg<&FirstAddressScope::duplicated>,
    ScopedGlobalPointerArg<&SecondAddressScope::duplicated>,
    ScopedGlobalPointerArg<&SecondAddressScope::duplicated>) {}
