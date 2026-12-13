static uint64_t k_sub_u64(uint64_t a, uint64_t b) { return a - b; }
static int64_t k_add_i64(int64_t a, int64_t b, const char *file, int line) {
    int64_t r = (int64_t)((uint64_t)a + (uint64_t)b);
    if (((a ^ r) & (b ^ r)) < 0) k_ovf(a, "+", b, "i64", file, line);
    return r;
}
static k_i64 step(k_i64 total_g, r_u64 quota, k_u64 limit, k_u64 length, k_u64 fd_g) {

    k_i64 t57, t58;
    r_u64 output_left_g = quota;
    k_u64 len_g = length;
k_i64 t39;
    k_u64 want_g;
    k_u64 a_g;
    k_u64 b_g;
    k_i64 written_g;
        if ((uint8_t)((k_u64)((k_u64)(len_g)) == (k_u64)(0))) {
            goto L26;
        }
        if ((uint8_t)((k_u64)((k_u64)((*output_left_g))) == (k_u64)(0))) {
            if ((uint8_t)((k_i64)((k_i64)(total_g)) == (k_i64)(0))) {
                t39 = -27;
            } else {
                t39 = total_g;
            }


            return t39;
        }
        a_g = len_g;
        b_g = (*output_left_g);
        {
            if ((uint8_t)((k_u64)((k_u64)(b_g)) < (k_u64)(a_g))) {
                want_g = b_g;
                goto L40;
            }
            want_g = a_g;
            goto L40;
        }
        L40:;
        written_g = relay(want_g);
        L41:;
        if ((uint8_t)((k_i64)((k_i64)(written_g)) < (k_i64)(0))) {
            if ((uint8_t)((k_i64)((k_i64)(total_g)) == (k_i64)(0))) {
                t57 = written_g;
            } else {
                t57 = total_g;
            }


            return t57;
        }
        (*output_left_g) = k_sub_u64((*output_left_g), (k_u64)K_RANGE((int64_t)(written_g), 0, 9223372036854775807LL, "u64", k_file59, 2952));
        total_g = k_add_i64(total_g, written_g, k_file59, 2953);
        if ((uint8_t)((k_u64)((k_u64)((k_u64)K_RANGE((int64_t)(written_g), 0, 9223372036854775807LL, "u64", k_file59, 2954))) < (k_u64)(len_g))) {
            goto L25;
        }
        L26:;
        advance = 1;
    L25:;
    t58 = total_g;


    return t58;
}
