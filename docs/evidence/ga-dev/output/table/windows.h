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
        t3 = k_add_i64((k_i64)(offset_g), i_g, k_file5, 34);
        uint8_t *t4 = src_g.data;
        value_g = (k_u64)(value_g | (k_shl_u64((k_u64)((k_u64)(t4[K_IDX((int64_t)(t3), src_g.len, k_file5, 34)])), (int64_t)(k_mul_i64((k_i64)(i_g), 8, k_file5, 34)))));
    }
    t5 = value_g;
    return t5;
    K_UNREACHABLE(k_file5, 32);
    t6 = (k_u64){0};
    return t6;
}
static k_i64 decode(k_u64 address_g, k_u64 count_g_input, k_i64 i_g, k_i64 prior) {
#ifdef WIN_MODEL
    k_u64 count_g = count_g_input;
#else
    k_u64 iovcnt_raw_g = count_g_input, iov_addr_g = address_g;
#endif
    k_i64 t0;
    k_i64 t1;
    k_i64 bytes_g;
    knix_execution_GuestAddress_g14 t2;
    k_u64 t3;
    k_i64 t4;
    k_rhdr vectors_g;
    k_i64 t5;
    sl_u8 t12;
    k_i64 t13;
    k_i64 start_g;
    k_u64 size_g;
    sl_u8 t20;
    k_u64 t21;
    k_i64 t22;
    knix_windows_io_WriteSpan_g15 t23;
    sl_u8 t28;
    k_u64 t29;
    knix_windows_io_WriteSpan_g15 t30;
if ((uint8_t)((k_u64)((k_u64)(count_g)) > (k_u64)(1024))) {
        t0 = -22;

        return t0;
    }
    if ((uint8_t)((k_u64)((k_u64)(count_g)) == (k_u64)(0))) {
        t1 = 0;

        return t1;
    }
    bytes_g = k_mul_i64((k_i64)((k_i64)K_RANGE_U(count_g, 9223372036854775807ULL, "i64", k_file56, 92)), 16, k_file56, 92);
    t2.value_g = address_g;
    t3 = knix_execution_accessible_g14_431(memory_g, t2, 4, k_sp + 0);
    if ((uint8_t)((k_u64)((k_u64)(t3)) < (k_u64)((k_u64)K_RANGE((int64_t)(bytes_g), 0, 9223372036854775807LL, "u64", k_file56, 93)))) {
        t4 = -14;

        return t4;
    }
    vectors_g.base = raw.e;
    vectors_g.len = bytes_g;
    CHECK(i_g < bytes_g / 16, "selected row");
    start_g = k_mul_i64((k_i64)(i_g), 16, k_file56, 100);
        uint8_t *t16 = (vectors_g.base);
        int64_t t17 = (vectors_g.len);
        int64_t t18 = 0;
        int64_t t19 = t17;
        t20.data = (uint8_t *)(t16) + t18; t20.len = t19 - t18;
        t21 = knix_elf_le64_g8(t20.data, t20.len, k_add_i64((k_i64)(start_g), 8, k_file56, 101));
        size_g = t21;
        if ((uint8_t)((k_u64)((k_u64)(size_g)) > (k_u64)(9223372036854775807LL))) {
            t22 = -22;


            return t22;
        }
        uint8_t *t24 = (vectors_g.base);
        int64_t t25 = (vectors_g.len);
        int64_t t26 = 0;
        int64_t t27 = t25;
        t28.data = (uint8_t *)(t24) + t26; t28.len = t27 - t26;
        t29 = knix_elf_le64_g8(t28.data, t28.len, start_g);
        t23.address_g = t29;
        t23.size_g = size_g;
        t30 = t23;
    base = t30.address_g;
    length = t30.size_g;
    decoded = 1;
    return 0;
}
