static int64_t k_add_i64(int64_t a, int64_t b, const char *file, int line) {
    int64_t r = (int64_t)((uint64_t)a + (uint64_t)b);
    if (((a ^ r) & (b ^ r)) < 0) k_ovf(a, "+", b, "i64", file, line);
    return r;
}
static int64_t k_mul_i64(int64_t a, int64_t b, const char *file, int line) {
    int64_t r = (int64_t)((uint64_t)a * (uint64_t)b);
    if (a && b &&
        ((a == -1 && b == INT64_MIN) || (b == -1 && a == INT64_MIN) || r / b != a))
        k_ovf(a, "*", b, "i64", file, line);
    return r;
}
static uint64_t k_shl_u64(uint64_t a, int64_t n) { return a << (n & 63); }
static uint64_t k_add_u64(uint64_t a, uint64_t b) { return a + b; }
static uint64_t k_mul_u64(uint64_t a, uint64_t b) { return a * b; }
static k_u64 knix_elf_le64_g8(void *src_g_data, int64_t src_g_len, k_i64 offset_g) {
    sl_u8 src_g; src_g.data = src_g_data; src_g.len = src_g_len;
    k_u64 value_g;
    k_i64 t0;
    k_i64 t3;
    k_u64 t5;
    k_u64 t6;
    value_g = 0;
    t0 = 8;
    for (k_i64 i_g = 0; i_g < t0; i_g++) {
        t3 = k_add_i64((k_i64)(offset_g), i_g, k_file7, 34);
        uint8_t *t4 = src_g.data;
        value_g = (k_u64)(value_g | (k_shl_u64((k_u64)((k_u64)(t4[K_IDX((int64_t)(t3), src_g.len, k_file7, 34)])), (int64_t)(k_mul_i64((k_i64)(i_g), 8, k_file7, 34)))));
    }
    t5 = value_g;
    return t5;
    K_UNREACHABLE(k_file7, 32);
    t6 = (k_u64){0};
    return t6;
}
static k_i64 decode(k_u64 address_g, k_u64 count_g_input, k_i64 i_g, k_i64 prior) {
#ifdef WIN_MODEL
    k_u64 count_g = count_g_input;
#else
    k_u64 iovcnt_raw_g = count_g_input, iov_addr_g = address_g;
#endif
    k_i64 count_g;
    k_i64 t2;
    k_i64 t3;
    k_u64 table_bytes_g;
    knix_execution_GuestAddress_g14 t4;
    k_u64 t5;
    k_i64 t6;
    k_i64 bytes_g;
    sl_u8 t11;
    k_i64 t12;
    k_i64 t13;
    k_i64 t14;
    sl_u8 t21;
    k_u64 t22;
    k_i64 t23;
    k_i64 total_g;
    k_i64 t24;
    k_u64 base_g;
    sl_u8 t31;
    k_u64 t32;
    k_u64 len_g;
    sl_u8 t37;
    k_u64 t38;
count_g = (k_i64)(iovcnt_raw_g);
    if ((uint8_t)((k_i64)((k_i64)(count_g)) < (k_i64)(0))) goto L1;
    if (!((uint8_t)((k_i64)((k_i64)(count_g)) > (k_i64)(1024)))) goto L0;
    L1:;
    {
        t2 = -22;

        return t2;
    }
    L0:;
    if ((uint8_t)((k_i64)((k_i64)(count_g)) == (k_i64)(0))) {
        t3 = 0;

        return t3;
    }
    table_bytes_g = k_mul_u64((k_u64)((k_u64)K_RANGE((int64_t)(count_g), 0, 9223372036854775807LL, "u64", k_file59, 2931)), 16);
    t4.value_g = iov_addr_g;
    t5 = knix_execution_accessible_g14_332(memory_g, t4, 4, k_sp + 0);
    if ((uint8_t)((k_u64)((k_u64)(t5)) < (k_u64)(table_bytes_g))) {
        t6 = -14;

        return t6;
    }
    a16_u8 *raw_g = &raw;
    bytes_g = (k_i64)K_RANGE_U(table_bytes_g, 9223372036854775807ULL, "i64", k_file59, 2938);
    uint8_t *t7 = (*raw_g).e;
    int64_t t8 = 16384;
    int64_t t9 = 0;
    int64_t t10 = bytes_g;
    if (t10 < t9 || t10 > t8) k_abort(K_E_SLICE, k_file59, 2939);
    t11.data = t7 + t9; t11.len = t10 - t9;
    t12 = knix_memory_read_g11(pid_g, iov_addr_g, t11.data, t11.len);
    if ((uint8_t)(!((k_i64)((k_i64)(t12)) == (k_i64)(bytes_g)))) {
        t13 = -14;


        return t13;
    }
    t14 = count_g;
    CHECK(i_g < t14, "selected row");

        uint8_t *t17 = (*raw_g).e;
        int64_t t18 = 16384;
        int64_t t19 = 0;
        int64_t t20 = bytes_g;
        t21.data = t17 + t19; t21.len = t20 - t19;
        t22 = knix_elf_le64_g8(t21.data, t21.len, k_add_i64((k_i64)(k_mul_i64((k_i64)(i_g), 16, k_file59, 2941)), 8, k_file59, 2941));
        if ((uint8_t)((k_u64)((k_u64)(t22)) > (k_u64)(9223372036854775807LL))) {
            t23 = -22;


            return t23;
        }

    k_i64 i_g_2 = i_g;

        uint8_t *t27 = (*raw_g).e;
        int64_t t28 = 16384;
        int64_t t29 = 0;
        int64_t t30 = bytes_g;
        t31.data = t27 + t29; t31.len = t30 - t29;
        t32 = knix_elf_le64_g8(t31.data, t31.len, k_mul_i64((k_i64)(i_g_2), 16, k_file59, 2945));
        base_g = t32;
        uint8_t *t33 = (*raw_g).e;
        int64_t t34 = 16384;
        int64_t t35 = 0;
        int64_t t36 = bytes_g;
        t37.data = t33 + t35; t37.len = t36 - t35;
        t38 = knix_elf_le64_g8(t37.data, t37.len, k_add_i64((k_i64)(k_mul_i64((k_i64)(i_g_2), 16, k_file59, 2946)), 8, k_file59, 2946));
        len_g = t38;
    base = base_g;
    length = len_g;
    decoded = 1;
    return 0;
}
