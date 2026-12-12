// Controlled BCC32 5.2 source for local discriminators and generated helpers.
// Compile with: bcc32 -c -RT -v bcc32_generated_names_probe.cpp

struct Object {
    Object(int);
    ~Object();
    int value;
};
Object::Object(int x) : value(x) {}
Object::~Object() {}

template<class T> struct StaticTemplate {
    static int value;
    static Object object;
    static int function(T);
};
template<class T> int StaticTemplate<T>::value = sizeof(T);
template<class T> Object StaticTemplate<T>::object(sizeof(T));
template<class T> int StaticTemplate<T>::function(T) { return value; }

int local_collisions(int selector) {
    if (selector) {
        class Local { public: virtual int method() { return 1; } };
        static Local local;
        return local.method();
    } else {
        class Local { public: virtual int method() { return 2; } };
        static Local local;
        return local.method();
    }
}

int overloaded_local(int x) {
    class Local { public: virtual int method() { return 3; } };
    static Local local;
    return local.method() + x;
}
int overloaded_local(double x) {
    class Local { public: virtual int method() { return 4; } };
    static Local local;
    return local.method() + (int)x;
}

Object global_object(7);
static Object file_static_object(8);

int use_remaining() {
    static Object guarded_object(9);
    return StaticTemplate<int>::function(1)
        + StaticTemplate<char>::function('x')
        + StaticTemplate<int>::object.value
        + StaticTemplate<char>::object.value
        + global_object.value + file_static_object.value + guarded_object.value;
}
