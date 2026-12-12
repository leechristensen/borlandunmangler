// One BCC32-built definition for every recovered overloadable-operator token.
struct Op {
    int value;
    Op(int v = 0) : value(v) {}
    Op operator+(const Op& x) const { return Op(value + x.value); }
    Op* operator&() { return this; }
    Op operator&(const Op& x) const { return Op(value & x.value); }
    Op& operator=(const Op& x) { value = x.value; return *this; }
    int operator&&(const Op& x) const { return value && x.value; }
    int operator||(const Op& x) const { return value || x.value; }
    Op operator()(int x) const { return Op(x); }
    Op operator,(const Op& x) const { return x; }
    Op operator~() const { return Op(~value); }
    Op& operator--() { --value; return *this; }
    Op operator/(const Op& x) const { return Op(value / x.value); }
    int operator==(const Op& x) const { return value == x.value; }
    int operator>=(const Op& x) const { return value >= x.value; }
    int operator>(const Op& x) const { return value > x.value; }
    Op& operator++() { ++value; return *this; }
    Op& operator*() { return *this; }
    int operator<=(const Op& x) const { return value <= x.value; }
    Op operator<<(int x) const { return Op(value << x); }
    int operator<(const Op& x) const { return value < x.value; }
    Op operator%(const Op& x) const { return Op(value % x.value); }
    Op operator*(const Op& x) const { return Op(value * x.value); }
    int operator!=(const Op& x) const { return value != x.value; }
    int operator!() const { return !value; }
    Op operator|(const Op& x) const { return Op(value | x.value); }
    Op& operator&=(const Op& x) { value &= x.value; return *this; }
    Op& operator/=(const Op& x) { value /= x.value; return *this; }
    Op& operator<<=(int x) { value <<= x; return *this; }
    Op& operator-=(const Op& x) { value -= x.value; return *this; }
    Op& operator%=(const Op& x) { value %= x.value; return *this; }
    Op& operator*=(const Op& x) { value *= x.value; return *this; }
    Op& operator|=(const Op& x) { value |= x.value; return *this; }
    Op& operator+=(const Op& x) { value += x.value; return *this; }
    Op& operator>>=(int x) { value >>= x; return *this; }
    Op operator>>(int x) const { return Op(value >> x); }
    Op& operator^=(const Op& x) { value ^= x.value; return *this; }
    Op operator-(const Op& x) const { return Op(value - x.value); }
    int& operator[](int) { return value; }
    Op operator^(const Op& x) const { return Op(value ^ x.value); }
    Op* operator->() { return this; }
    Op operator->*(int Op::*member) { return Op(this->*member); }
    operator int() const { return value; }
    static void* operator new(unsigned int size);
    static void operator delete(void* memory);
    static void* operator new[](unsigned int size);
    static void operator delete[](void* memory);
};

void* Op::operator new(unsigned int) { return 0; }
void Op::operator delete(void*) {}
void* Op::operator new[](unsigned int) { return 0; }
void Op::operator delete[](void*) {}

int use_all_operators(Op& a, Op& b, int Op::*member) {
    Op c = a + b; Op* address = &a; c = a & b; c = b;
    int result = (a && b) + (a || b); c = a(1); c = (a, b); c = ~a;
    --a; c = a / b; result += (a == b) + (a >= b) + (a > b); ++a;
    c = *a; result += (a <= b) + (a < b); c = a << 1; c = a % b;
    c = a * b; result += (a != b) + !a; c = a | b;
    a &= b; a /= b; a <<= 1; a -= b; a %= b; a *= b; a |= b; a += b;
    a >>= 1; c = a >> 1; a ^= b; c = a - b; result += a[0]; c = a ^ b;
    address = a.operator->(); c = a.operator->*(member); result += int(a);
    Op* one = new Op; delete one; Op* many = new Op[2]; delete[] many;
    return result + c.value + address->value;
}
