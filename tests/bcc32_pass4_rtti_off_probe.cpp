// BCC32 5.2 proof for structurally empty compiler slots with RTTI disabled.
// Compile with: bcc32 -c -RT- -v bcc32_pass4_rtti_off_probe.cpp

struct Base { virtual int f(); virtual ~Base(); };
int Base::f() { return 1; }
Base::~Base() {}

struct Derived : virtual Base {
    int f();
    ~Derived();
};
int Derived::f() { try { throw 1; } catch (int) { return 2; } }
Derived::~Derived() {}

template<class T> struct Holder {
    static Derived object;
    virtual int emit(T);
};
template<class T> Derived Holder<T>::object;
template<class T> int Holder<T>::emit(T) { return object.f(); }

Holder<int> holder;
int use_pass4_rtti_off() { return holder.emit(3); }
