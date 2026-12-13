void meter(void) {
    k_u64 count, address, readable, span;
    k_i64 index, response;
    __CPROVER_assume(readable <= UINT64_MAX - address);
    __CPROVER_assume(index >= 0 && index < 1024 && (!count || (k_u64)index < count));
    __CPROVER_assume(response <= 16384);
    available = readable;
    received = response;
    origin = index * 16;
    for (unsigned i = 0; i < 8; i++)
        raw.e[8+i] = (span >> (8*i)) & 255;
    k_i64 actual = validate(address, count, index);
    int valid = count > 0 && count <= 1024;
    int access = valid && count <= readable / 16;
    int loaded = access && response == (k_i64)count * 16;
    k_i64 expected = count > 1024 ? -22 : !count ? 0 : !loaded ? -14 :
                     span > INT64_MAX ? -22 : (k_i64)count;
    CHECK(actual == expected, "file table admission");
    CHECK(checked == valid && (!checked || checked_address == address), "access gate");
    CHECK(reads == access && (!reads || read_address == address), "read location");
    CHECK(!reads || extent == (k_i64)count * 16, "read extent");
    COVER(!count && !checked);
    COVER(count == 1025 && actual == -22);
    COVER(count == UINT64_MAX && actual == -22);
    COVER(count == 1024 && index == 1023 && readable == 16384 && span == INT64_MAX && actual == 1024);
    COVER(count == 1024 && readable == 16383 && actual == -14);
    COVER(loaded && index > 0 && span == (1ULL << 63) && actual == -22);
    COVER(access && count == 1024 && response == 16383 && actual == -14);
}
