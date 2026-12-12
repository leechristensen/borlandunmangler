// BCC32 5.2 proof for linker semantic function/data and scope classification.
int pass15_plain = 1;
void pass15_plain_function() {}

namespace Pass15Scope {
int plain = 2;
void plain_function() {}
}

int pass15_use_all() {
  pass15_plain_function();
  Pass15Scope::plain_function();
  return pass15_plain + Pass15Scope::plain;
}
