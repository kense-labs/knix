static uint64_t k_sub_u64(uint64_t a, uint64_t b) { return a - b; }
static k_i64 stream(r_u64 output_left_g, k_u64 length) {
k_u64 args[4] = {0, 0, 0, length};
struct { k_u64 *data; } frame_g = {args};
k_i64 t588, t589, t593, t594, result_g;
k_u64 a_g_2, b_g, count_g;
k_u64 *t587 = frame_g.data;
if ((uint8_t)((k_u64)((k_u64)(t587[3])) == (k_u64)(0))) {
t588 = 0;
return t588;
}
if ((uint8_t)((k_u64)((k_u64)((*output_left_g))) == (k_u64)(0))) {
t589 = -27;
return t589;
}
k_u64 *t590 = frame_g.data;
a_g_2 = t590[3];
b_g = (*output_left_g);
{
if ((uint8_t)((k_u64)((k_u64)(b_g)) < (k_u64)(a_g_2))) {
count_g = b_g;
goto L591;
}
count_g = a_g_2;
goto L591;
}
L591:;
k_u64 *t592 = frame_g.data;
t593 = relay(count_g);
result_g = t593;
if ((uint8_t)((k_i64)((k_i64)(result_g)) > (k_i64)(0))) {
(*output_left_g) = k_sub_u64((*output_left_g), (k_u64)K_RANGE((int64_t)(result_g), 0, 9223372036854775807LL, "u64", k_file59, 810));
}
t594 = result_g;
return t594;
}
