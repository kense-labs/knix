static uint64_t k_sub_u64(uint64_t a, uint64_t b) { return a - b; }
static uint64_t k_add_u64(uint64_t a, uint64_t b) { return a + b; }
static k_u64 knix_windows_admission_worker_output_record_g22(k_u64 view_g, r_u64 used_g, k_u64 fd_g, k_u64 size_g) {
    a2_u64 t0;
    a2_u64 header_g;
    k_u64 t1;
    r_u64 t2;
    k_u64 t3;
    k_u64 t4;
    k_u64 address_g;
    k_u64 t5;
    k_u64 t6;
    t0.e[0] = fd_g;
    t0.e[1] = size_g;
    header_g = t0;
    t1 = k_add_u64((k_u64)(view_g), (*used_g));
    t2 = &header_g.e[0];
    t3 = 16;
    t4 = k_dl23_memcpy_call(t1, t2, t3);
    address_g = k_add_u64((k_u64)(k_add_u64((k_u64)(view_g), (*used_g))), 16);
    (*used_g) = k_add_u64((*used_g), k_add_u64((k_u64)(size_g), 16));
    t5 = address_g;
    return t5;
    K_UNREACHABLE(k_file4, 585);
    t6 = (k_u64){0};
    return t6;
}
static k_i64 knix_windows_run_write_guest_stream_g16(r_knix_execution_GuestMemory_g14 memory_g, r_knix_x64_code_CodeMap_g13 code_g, k_u64 output_g, r_u64 used_g, k_u64 fd_g, k_u64 address_g, k_u64 length_g, k_u64 output_limit_g, int64_t k_sp) {
    k_i64 t1;
    k_i64 t2;
    k_u64 room_g;
    k_i64 t3;
    k_u64 size_g;
    k_u64 a_g;
    k_u64 b_g;
    k_u64 readable_g;
    knix_execution_GuestAddress_g14 t5;
    k_u64 t6;
    k_u64 copied_g;
    k_u64 a_g_2;
    k_u64 b_g_2;
    k_i64 t8;
    k_u64 destination_g;
    k_u64 t9;
    k_i64 t10;
    k_i64 t11;
    if (!((uint8_t)(!((k_u64)((k_u64)(fd_g)) == (k_u64)(1))))) goto L0;
    if (!((uint8_t)(!((k_u64)((k_u64)(fd_g)) == (k_u64)(2))))) goto L0;
    {
        t1 = -9;
        return t1;
    }
    L0:;
    if ((uint8_t)((k_u64)((k_u64)(length_g)) == (k_u64)(0))) {
        t2 = 0;
        return t2;
    }
    room_g = k_sub_u64((k_u64)(output_limit_g), (*used_g));
    if ((uint8_t)((k_u64)((k_u64)(room_g)) <= (k_u64)(16))) {
        t3 = -27;
        return t3;
    }
    a_g = length_g;
    b_g = k_sub_u64((k_u64)(room_g), 16);
    {
        if ((uint8_t)((k_u64)((k_u64)(b_g)) < (k_u64)(a_g))) {
            size_g = b_g;
            goto L4;
        }
        size_g = a_g;
        goto L4;
    }
    L4:;
    t5.value_g = address_g;
    t6 = knix_execution_accessible_g14_431(memory_g, t5, 4, k_sp + 0);
    readable_g = t6;
    a_g_2 = size_g;
    b_g_2 = readable_g;
    {
        if ((uint8_t)((k_u64)((k_u64)(b_g_2)) < (k_u64)(a_g_2))) {
            copied_g = b_g_2;
            goto L7;
        }
        copied_g = a_g_2;
        goto L7;
    }
    L7:;
    if ((uint8_t)((k_u64)((k_u64)(copied_g)) == (k_u64)(0))) {
        t8 = -14;
        return t8;
    }
    t9 = knix_windows_admission_worker_output_record_g22(output_g, used_g, fd_g, copied_g);
    destination_g = t9;
    knix_windows_code_copy_to_native_g17((&K_GL->knix_windows_sfi_g_code_g16), address_g, destination_g, copied_g, k_sp + 0);
    t10 = (k_i64)K_RANGE_U(copied_g, 9223372036854775807ULL, "i64", k_file10, 135);
    return t10;
    K_UNREACHABLE(k_file10, 122);
    t11 = (k_i64){0};
    return t11;
}
