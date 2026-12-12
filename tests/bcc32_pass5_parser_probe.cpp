// BCC32 5.2 proof for canonical empty parameter lists, repeated-type
// back-references, and redundant signed aliases.
// Compile with: bcc32 -c -RT -v bcc32_pass5_parser_probe.cpp

void only_varargs(...) {}
void no_args() {}

typedef int (*OnlyVarargsCallback)(...);
typedef int (*NoArgsCallback)();

void takes_only_varargs(OnlyVarargsCallback callback) {
  callback(1);
}

void takes_no_args(NoArgsCallback callback) {
  callback();
}

void repeated_ptrs(int *left, int *right) {
  *left = *right;
}

void explicit_signed(signed short, signed int, signed long, signed __int64) {}
