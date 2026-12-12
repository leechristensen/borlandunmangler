template<class T> void consume_pass9_a(T, T, int) {}
template<class T> void consume_pass9_b(T, T, int) {}
template<class T> void consume_pass9_c(T, T, int) {}
template<class T> void consume_pass9_d(T, T, int) {}

struct HostPass9 {
  HostPass9();
  void operator()(double);
};

HostPass9::HostPass9() {
  { class Local { public: virtual int f() { return 1; } }; Local a; consume_pass9_a(a, a, 1); a.f(); }
  { class Local { public: virtual int f() { return 2; } }; Local b; consume_pass9_b(b, b, 2); b.f(); }
}

void HostPass9::operator()(double) {
  { class Local { public: virtual int f() { return 3; } }; Local a; consume_pass9_c(a, a, 3); a.f(); }
  { class Local { public: virtual int f() { return 4; } }; Local b; consume_pass9_d(b, b, 4); b.f(); }
}

void force_pass9() { HostPass9 host; host(1.0); }
