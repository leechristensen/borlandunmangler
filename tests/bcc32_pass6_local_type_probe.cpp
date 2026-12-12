template <class T> void collision_one(T, int) {}
template <class T> void collision_two(T, int) {}
template <class T> void collision_repeat(T, T, int) {}

void local_collisions(int selector) {
    if (selector) {
        class Local { public: int member; virtual int value() { return 1; } };
        Local value;
        collision_one(value, selector);
        collision_repeat(value, value, selector);
        value.value();
    } else {
        class Local { public: int member; virtual int value() { return 2; } };
        Local value;
        collision_two(value, selector);
        value.value();
    }
}
