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
    a16_u8 t7;
    a16_u8 raw_g;
    k_i64 total_g;
    k_i64 t8;
    sl_u8 t15;
    k_i64 t16;
    k_i64 t17;
    k_u64 base_g;
    sl_u8 t22;
    k_u64 t23;
    k_u64 len_g;
    sl_u8 t28;
    k_u64 t29;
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
    memset(t7.e, 0, 16 * sizeof(t7.e[0]));
    raw_g = t7;
    total_g = 0;
    t8 = count_g;
    CHECK(i_g < t8, "selected row");
    total_g = prior;
    uint8_t *t11 = raw_g.e;
        int64_t t12 = 16;
        int64_t t13 = 0;
        int64_t t14 = t12;
        t15.data = t11 + t13; t15.len = t14 - t13;
        t16 = knix_memory_read_g11(pid_g, k_add_u64((k_u64)(iov_addr_g), k_mul_u64((k_u64)((k_u64)K_RANGE((int64_t)(i_g), 0, 9223372036854775807LL, "u64", k_file59, 2938)), 16)), t15.data, t15.len);
        if ((uint8_t)(!((k_i64)((k_i64)(t16)) == (k_i64)(16)))) {
            if ((uint8_t)((k_i64)((k_i64)(total_g)) == (k_i64)(0))) {
                t17 = -14;
            } else {
                t17 = total_g;
            }
            return t17;
        }
        uint8_t *t18 = raw_g.e;
        int64_t t19 = 16;
        int64_t t20 = 0;
        int64_t t21 = t19;
        t22.data = t18 + t20; t22.len = t21 - t20;
        t23 = knix_elf_le64_g8(t22.data, t22.len, 0);
        base_g = t23;
        uint8_t *t24 = raw_g.e;
        int64_t t25 = 16;
        int64_t t26 = 0;
        int64_t t27 = t25;
        t28.data = t24 + t26; t28.len = t27 - t26;
        t29 = knix_elf_le64_g8(t28.data, t28.len, 8);
        len_g = t29;
    base = base_g;
    length = len_g;
    decoded = 1;
    return 0;
}
