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
static k_i64 validate(k_u64 iov_addr_g, k_u64 iovcnt_raw_g, k_i64 i_g) {
    uint8_t *raw_g_data = raw.e;
    int64_t raw_g_len = 16384;

    sl_u8 raw_g; raw_g.data = raw_g_data; raw_g.len = raw_g_len;
    k_i64 t0;
    k_i64 t1;
    k_i64 count_g;
    k_i64 bytes_g;
    knix_execution_GuestAddress_g14 t2;
    k_u64 t3;
    k_i64 t4;
    sl_u8 t9;
    k_i64 t10;
    k_i64 t11;
    k_i64 t12;
    sl_u8 t19;
    k_u64 t20;
    k_i64 t21;
    k_i64 t22;
    k_i64 t23;
    if ((uint8_t)((k_u64)((k_u64)(iovcnt_raw_g)) > (k_u64)(1024))) {
        t0 = -22;
        return t0;
    }
    if ((uint8_t)((k_u64)((k_u64)(iovcnt_raw_g)) == (k_u64)(0))) {
        t1 = 0;
        return t1;
    }
    count_g = (k_i64)K_RANGE_U(iovcnt_raw_g, 9223372036854775807ULL, "i64", k_file59, 2960);
    bytes_g = k_mul_i64((k_i64)(count_g), 16, k_file59, 2961);
    t2.value_g = iov_addr_g;
    t3 = knix_execution_accessible_g14_332(memory_g, t2, 4, k_sp + 0);
    if ((uint8_t)((k_u64)((k_u64)(t3)) < (k_u64)((k_u64)K_RANGE((int64_t)(bytes_g), 0, 9223372036854775807LL, "u64", k_file59, 2962)))) {
        t4 = -14;
        return t4;
    }
    uint8_t *t5 = raw_g.data;
    int64_t t6 = raw_g.len;
    int64_t t7 = 0;
    int64_t t8 = bytes_g;
    if (t8 < t7 || t8 > t6) k_abort(K_E_SLICE, k_file59, 2965);
    t9.data = t5 + t7; t9.len = t8 - t7;
    t10 = knix_memory_read_g11(pid_g, iov_addr_g, t9.data, t9.len);
    if ((uint8_t)(!((k_i64)((k_i64)(t10)) == (k_i64)(bytes_g)))) {
        t11 = -14;
        return t11;
    }
    t12 = count_g;
    CHECK(i_g < t12, "selected row");
    {
        uint8_t *t15 = raw_g.data;
        int64_t t16 = raw_g.len;
        int64_t t17 = 0;
        int64_t t18 = bytes_g;
        t19.data = t15 + t17; t19.len = t18 - t17;
        t20 = knix_elf_le64_g8(t19.data, t19.len, k_add_i64((k_i64)(k_mul_i64((k_i64)(i_g), 16, k_file59, 2967)), 8, k_file59, 2967));
        if ((uint8_t)((k_u64)((k_u64)(t20)) > (k_u64)(9223372036854775807LL))) {
            t21 = -22;
            return t21;
        }
    }
    t22 = count_g;
    return t22;
    K_UNREACHABLE(k_file59, 2956);
    t23 = (k_i64){0};
    return t23;
}
