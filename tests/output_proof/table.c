#include <stdint.h>
#include <string.h>
typedef uint64_t k_u64;
typedef int64_t k_i64;
typedef struct { uint8_t *data; k_i64 len; } sl_u8;
typedef struct { uint8_t e[16]; } a16_u8;
typedef struct { k_u64 value_g; } knix_execution_GuestAddress_g14;
typedef struct { k_u64 address_g, size_g; } knix_windows_io_WriteSpan_g15;
typedef struct { uint8_t *base; k_i64 len; } k_rhdr;
#define CHECK(x, label) __CPROVER_assert(x, label)
#ifdef WITNESSES
#define COVER(x) __CPROVER_cover(x)
#else
#define COVER(x) ((void)0)
#endif
#define k_file5 0
#define k_file7 0
#define k_file56 0
#define k_file59 0
#define k_abort(...) CHECK(0, "valid snapshot slice")
#define k_ovf(...) CHECK(0, "no arithmetic overflow")
#define K_UNREACHABLE(...) CHECK(0, "unreachable")
#define K_RANGE(v, ...) (v)
#define K_RANGE_U(v, ...) (v)
static a16_u8 raw;
static k_u64 base, length, available, checked_address, read_address;
static k_i64 origin, received, extent;
static unsigned checked, reads, decoded;
static k_u64 accessible(k_u64 addr, int mode) {
    CHECK(mode == 4, "read permission");
    checked_address = addr;
    ++checked;
    return available;
}
#define knix_execution_accessible_g14_431(m,a,p,s) accessible((a).value_g,p)
#define knix_execution_accessible_g14_332(m,a,p,s) accessible((a).value_g,p)
#define knix_memory_read_g11(pid,a,p,n) read_row(a,p,n)
static k_i64 read_row(k_u64 addr, uint8_t *data, k_i64 size) {
    CHECK(size > 0 && size <= 16384 && data == raw.e, "snapshot capacity");
    extent = size;
    read_address = addr;
    ++reads;
    // raw contains the symbolic projection of the returned table.
    return received;
}
// Windows indexes a full table. Project the selected row onto 16 symbolic bytes.
static k_i64 index_in_row(k_i64 index, k_i64 size) {
    CHECK(index >= 0 && index < size, "slice bounds");
    CHECK(index >= origin && index < origin + 16, "row bounds");
    return index - origin;
}
#define K_IDX(i,n,...) index_in_row(i,n)
#include "meter.h"

void meter(void) {
    k_u64 count, address, readable, expected_base, expected_length;
    k_i64 index, response;
    __CPROVER_assume(readable <= UINT64_MAX - address);
    __CPROVER_assume(index >= 0 && index < 1024 && (!count || (k_u64)index < count));
    __CPROVER_assume(response <= 16384);
    available = readable;
    received = response;
    for (unsigned i = 0; i < 8; i++) {
        raw.e[i] = (expected_base >> (8*i)) & 255;
        raw.e[8+i] = (expected_length >> (8*i)) & 255;
    }
    origin = index * 16;
    k_i64 actual = decode(address, count, index, 0);
    int valid = count > 0 && count <= 1024;
    int access = valid && count <= readable / 16;
    CHECK(checked == valid && (!checked || checked_address == address), "access gate");
    k_i64 expected = count > 1024 ? -22 : !count ? 0 : !access ? -14 : 0;
    int success = access;
#ifndef WIN_MODEL
    CHECK(reads == access && (!reads || read_address == address), "read location");
    CHECK(!reads || extent == (k_i64)count * 16, "read extent");
    if (access && response != (k_i64)count * 16) {
        success = 0;
        expected = -14;
    }
#endif
    if (success && expected_length > INT64_MAX) {
        success = 0;
        expected = -22;
    }
    CHECK(actual == expected && decoded == success, "table admission");
    CHECK(!decoded || (base == expected_base && length == expected_length), "little endian fields");
    COVER(!count && !checked);
    COVER(count == 1025 && actual == -22);
    COVER(count == UINT64_MAX && actual == -22);
    COVER(count == 1024 && index == 1023 && readable == 16384 && decoded);
    COVER(count == 1024 && readable == 16383 && actual == -14);
    COVER(decoded && expected_base == UINT64_MAX && expected_length == INT64_MAX);
#ifdef WIN_MODEL
    COVER(access && expected_length == (1ULL << 63) && actual == -22);
#else
    COVER(access && count == 1024 && response == 16383 && actual == -14);
#endif
}
