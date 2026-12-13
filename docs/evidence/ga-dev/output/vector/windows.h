static uint64_t k_sub_u64(uint64_t a, uint64_t b) { return a - b; }
static int64_t k_add_i64(int64_t a, int64_t b, const char *file, int line) {
    int64_t r = (int64_t)((uint64_t)a + (uint64_t)b);
    if (((a ^ r) & (b ^ r)) < 0) k_ovf(a, "+", b, "i64", file, line);
    return r;
}
static uint64_t k_add_u64(uint64_t a, uint64_t b) { return a + b; }
static k_i64 step(k_i64 total_g, r_u64 quota, k_u64 limit, k_u64 length, k_u64 fd_g) {

    k_i64 t31, t32;
    struct { k_u64 address_g, size_g; } span_g = {0, length};
    void *memory_g = 0;
    r_u64 used_g = quota;
    k_u64 output_g = 0, output_limit_g = limit;
k_i64 result_g;
    r_knix_execution_GuestMemory_g14 memory_g_2;
    k_u64 output_g_2;
    r_u64 used_g_2;
    k_u64 fd_g_2;
    k_u64 address_g_2;
    k_u64 length_g;
    k_u64 output_limit_g_2;
    k_u64 room_g;
    k_u64 size_g;
    k_u64 a_g;
    k_u64 b_g;
    k_u64 readable_g;
    knix_execution_GuestAddress_g14 t9;
    k_u64 t10;
    k_u64 copied_g;
    k_u64 a_g_2;
    k_u64 b_g_2;
    k_u64 destination_g;
    k_u64 view_g;
    r_u64 used_g_3;
    k_u64 fd_g_3;
    k_u64 size_g_2;
    a2_u64 t13;
    a2_u64 header_g;
    k_u64 t14;
    r_u64 t15;
    k_u64 t16;
    k_u64 t17;
    k_u64 address_g_3;
    k_u64 address_g_4;
    k_u64 destination_g_2;
    k_u64 size_g_3;
memory_g_2 = memory_g;
        output_g_2 = output_g;
        used_g_2 = used_g;
        fd_g_2 = fd_g;
        address_g_2 = span_g.address_g;
        length_g = span_g.size_g;
        output_limit_g_2 = output_limit_g;
        {
            if (!((uint8_t)(!((k_u64)((k_u64)(fd_g_2)) == (k_u64)(1))))) goto L7;
            if (!((uint8_t)(!((k_u64)((k_u64)(fd_g_2)) == (k_u64)(2))))) goto L7;
            {
                result_g = -9;
                goto L6;
            }
            L7:;
            if ((uint8_t)((k_u64)((k_u64)(length_g)) == (k_u64)(0))) {
                result_g = 0;
                goto L6;
            }
            room_g = k_sub_u64((k_u64)(output_limit_g_2), (*used_g_2));
            if ((uint8_t)((k_u64)((k_u64)(room_g)) <= (k_u64)(16))) {
                result_g = -27;
                goto L6;
            }
            a_g = length_g;
            b_g = k_sub_u64((k_u64)(room_g), 16);
            {
                if ((uint8_t)((k_u64)((k_u64)(b_g)) < (k_u64)(a_g))) {
                    size_g = b_g;
                    goto L8;
                }
                size_g = a_g;
                goto L8;
            }
            L8:;
            t9.value_g = address_g_2;
            t10 = knix_execution_accessible_g14_431(memory_g_2, t9, 4, k_sp + 1);
            readable_g = t10;
            a_g_2 = size_g;
            b_g_2 = readable_g;
            {
                if ((uint8_t)((k_u64)((k_u64)(b_g_2)) < (k_u64)(a_g_2))) {
                    copied_g = b_g_2;
                    goto L11;
                }
                copied_g = a_g_2;
                goto L11;
            }
            L11:;
            if ((uint8_t)((k_u64)((k_u64)(copied_g)) == (k_u64)(0))) {
                result_g = -14;
                goto L6;
            }
            view_g = output_g_2;
            used_g_3 = used_g_2;
            fd_g_3 = fd_g_2;
            size_g_2 = copied_g;
            {
                t13.e[0] = fd_g_3;
                t13.e[1] = size_g_2;
                header_g = t13;
                t14 = k_add_u64((k_u64)(view_g), (*used_g_3));
                t15 = &header_g.e[0];
                t16 = 16;
                t17 = k_dl23_memcpy_call(t14, t15, t16);
                address_g_3 = k_add_u64((k_u64)(k_add_u64((k_u64)(view_g), (*used_g_3))), 16);
                (*used_g_3) = k_add_u64((*used_g_3), k_add_u64((k_u64)(size_g_2), 16));
                destination_g = address_g_3;
                goto L12;
            }
            L12:;
            address_g_4 = address_g_2;
            destination_g_2 = destination_g;
            size_g_3 = copied_g;
            payload(destination_g_2, size_g_3);
            result_g = (k_i64)K_RANGE_U(copied_g, 9223372036854775807ULL, "i64", k_file10, 135);
            goto L6;
        }
        L6:;
        if ((uint8_t)((k_i64)((k_i64)(result_g)) < (k_i64)(0))) {
            if ((uint8_t)((k_i64)((k_i64)(total_g)) == (k_i64)(0))) {
                t31 = result_g;
            } else {
                t31 = total_g;
            }

            return t31;
        }
        total_g = k_add_i64(total_g, result_g, k_file10, 147);
        if ((uint8_t)(!((k_u64)((k_u64)((k_u64)K_RANGE((int64_t)(result_g), 0, 9223372036854775807LL, "u64", k_file10, 148))) == (k_u64)(span_g.size_g)))) {
            goto L4;
        }
        advance = 1;
    L4:;
    t32 = total_g;

    return t32;
}
