struct Pass10Unary { int value; };

Pass10Unary *operator &(Pass10Unary &value);
Pass10Unary &operator *(Pass10Unary &value);
Pass10Unary operator +(Pass10Unary value);
Pass10Unary operator -(Pass10Unary value);
Pass10Unary operator ~(Pass10Unary value);
int operator !(Pass10Unary value);

void consume_pass10_unary() {
  Pass10Unary value;
  Pass10Unary *pointer = &value;
  Pass10Unary copy1 = +value;
  Pass10Unary copy2 = -value;
  Pass10Unary copy3 = ~value;
  int result = !value;
  Pass10Unary &reference = *value;
  if (result) reference.value = copy1.value + copy2.value + copy3.value;
  if (pointer) pointer->value = reference.value;
}
