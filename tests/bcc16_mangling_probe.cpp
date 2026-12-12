template<class T> struct Box { static T value; };
template<class T> T Box<T>::value;

namespace Ns {
struct C {
  int method(int, const char *);
  static int data;
  C();
  ~C();
  operator int() const;
};
int C::method(int, const char *) { return 0; }
int C::data = 0;
C::C() {}
C::~C() {}
C::operator int() const { return 0; }
}

void pointer_forms(int near *, int far *, int huge *) {}
void calling_forms(int) {}
Box<int> force_box;
