namespace outer {

template <class T, int N> struct Box {
    T value[N];
    Box();
    ~Box();
    T &operator[](int);
    operator T *();
    int method(const T *, volatile long &) const;
    static T static_value;
};

template <class T, int N> Box<T, N>::Box() {}
template <class T, int N> Box<T, N>::~Box() {}
template <class T, int N> T &Box<T, N>::operator[](int i) { return value[i]; }
template <class T, int N> Box<T, N>::operator T *() { return value; }
template <class T, int N>
int Box<T, N>::method(const T *, volatile long &) const { return N; }

template <class T, int N> T Box<T, N>::static_value;

Box<char, 3> char_box;

int use_box() {
    volatile long value = 0;
    char_box[0] = 'a';
    return char_box.method(char_box.value, value);
}

class Base {
public:
    virtual ~Base();
    virtual int run(int, ...);
};

Base::~Base() {}
int Base::run(int value, ...) { return value; }

int __cdecl cdecl_function(int, char *) { return 1; }
int __stdcall stdcall_function(unsigned long) { return 2; }
int __fastcall fastcall_function(short) { return 3; }

int takes_function(int (*callback)(double), int Base::*member) {
    (void)member;
    return callback(1.0);
}

} // namespace outer
