namespace FirstMemberScope { struct Owner { int duplicated; }; }
namespace SecondMemberScope { struct Owner { int duplicated; }; }
struct DerivedOwners : FirstMemberScope::Owner, SecondMemberScope::Owner {};
template <int DerivedOwners::*Pointer> struct DerivedMemberArg {};

void repeated_member_targets(
    DerivedMemberArg<&FirstMemberScope::Owner::duplicated>,
    DerivedMemberArg<&SecondMemberScope::Owner::duplicated>,
    DerivedMemberArg<&SecondMemberScope::Owner::duplicated>) {}
