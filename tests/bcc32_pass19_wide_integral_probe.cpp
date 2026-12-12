// Direct BCC32 5.2 frontend probe for the `$j` template-value producer.
// Cleaned Ghidra proves the latent nonzero helper behavior at 0x004711d8;
// this source records which raw values the stock frontend actually forwards.

template<__int64 Value> struct Pass19Wide {};

void pass19_wide_zero(Pass19Wide<0>) {}
void pass19_wide_one(Pass19Wide<1>) {}
void pass19_wide_ten(Pass19Wide<10>) {}
void pass19_wide_hundred(Pass19Wide<100>) {}
void pass19_wide_one_twenty(Pass19Wide<120>) {}
void pass19_wide_i32_max(Pass19Wide<2147483647>) {}
void pass19_wide_u32_plus_one(Pass19Wide<4294967297>) {}
void pass19_wide_negative(Pass19Wide<-4294967297>) {}
