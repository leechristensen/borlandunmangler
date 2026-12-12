namespace Deep {
template<class T> void consume(T, T, int) {}

struct Host {
  void method(int);
};

void Host::method(int n) {
  class Local {};
  Local local;
  consume(local, local, n);
}
}

struct Local {};
void global_plain(Local, Local, int) {}
