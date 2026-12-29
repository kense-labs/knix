#include <stdint.h>
typedef uint64_t k_u64, *r_u64;
typedef int64_t k_i64;
#define K_RANGE(v, ...) (v)
#define K_RANGE_U(v, ...) (v)
#define K_UNREACHABLE(...) __CPROVER_assert(0, "unreachable")
#define CHECK(x, label) __CPROVER_assert(x, label)
#ifdef WITNESSES
#define COVER(x) __CPROVER_cover(x)
#else
#define COVER(x) ((void)0)
#endif

#ifdef WIN_MODEL
typedef struct { k_u64 e[2]; } a2_u64;
typedef struct { k_u64 value_g; } knix_execution_GuestAddress_g14;
typedef void *r_knix_execution_GuestMemory_g14, *r_knix_x64_code_CodeMap_g13;
static k_u64 readable, header_at, header_fd, header_size, bytes_at, bytes_size;
static unsigned headers, copies;
#define knix_execution_accessible_g14_564(m,a,p) (readable)
typedef struct { k_u64 *data; k_i64 len; } sl_u64;
typedef struct { uint8_t *data; k_i64 len; } sl_u8;
typedef uint8_t *r_u8;
#define k_is_le() 1
#define k_abort(...) CHECK(0, "little endian host")
#define K_IDX(i,n,...) (CHECK((i) >= 0 && (i) < (n), "header index"), (i))
#define knix_windows_byte_address(p) ((k_u64)(uintptr_t)(p))
static k_u64 k_dl22_memcpy_call(k_u64 address, k_u64 source, k_u64 n) {
    const k_u64 *words = (const k_u64 *)(uintptr_t)source;
    CHECK(n == 16, "header size");
    ++headers;
    header_at = address;
    header_fd = words[0];
    header_size = words[1];
    return address;
}
#define knix_windows_code_copy_to_native_g17(code,src,dest,n) \
    do { ++copies; bytes_at = (dest); bytes_size = (n); } while (0)
#else
static int64_t response;
static uint64_t offered;
static unsigned calls;
static k_i64 relay(k_u64 count) {
    ++calls;
    offered = count;
    return response;
}
#endif
#include "meter.h"

void meter(void) {
    uint64_t limit, used, length;
    __CPROVER_assume(limit >= 1048576 && limit <= 67108864 && used <= limit);
    uint64_t remaining = limit - used;
#ifdef WIN_MODEL
    uint64_t fd, base, accessible;
    __CPROVER_assume(base <= UINT64_MAX - limit);
    readable = accessible;
    uint64_t final = used;
    int64_t result = knix_windows_run_write_guest_stream_g16(0, 0, base, &final, fd, 0, length, limit);
    int valid_fd = fd == 1 || fd == 2;
    uint64_t budget = remaining > 16 ? remaining - 16 : 0;
    uint64_t possible = length < accessible ? length : accessible;
    uint64_t take = possible < budget ? possible : budget;
    int64_t expected = !valid_fd ? -9 : !length ? 0 : !budget ? -27 : !accessible ? -14 : (int64_t)take;
    CHECK(result == expected, "exact stream return");
    CHECK(final <= limit && final >= used, "bounded usage");
    CHECK(final == used + (expected > 0 ? 16 + take : 0), "exact debit");
    CHECK(headers == (expected > 0) && copies == headers, "no output on error");
    if (expected > 0) {
        CHECK(header_at == base + used && header_fd == fd && header_size == take, "record metadata");
        CHECK(bytes_at == header_at + 16 && bytes_size == take && bytes_at + bytes_size == base + final,
              "payload extent");
    }
    COVER(fd == 1 && remaining == 17 && length > 1 && result == 1);
    COVER(fd == 2 && result > 0 && (uint64_t)result == length);
    COVER(result == -27 && remaining == 16);
    COVER(result == -14);
    COVER(result == -9);
    COVER(result > 0 && (uint64_t)result == accessible && accessible < length && accessible < budget);
#else
    int64_t actual;
    uint64_t want = length < remaining ? length : remaining;
    __CPROVER_assume(actual <= 0 || (uint64_t)actual <= want);
    response = actual;
    uint64_t left = remaining;
    int64_t result = stream(&left, length);
    CHECK(result == (!length ? 0 : !remaining ? -27 : actual), "exact stream return");
    CHECK(left <= remaining, "bounded usage");
    CHECK(remaining - left == (result > 0 ? (uint64_t)result : 0), "exact debit");
    CHECK(calls == (want > 0) && offered == want, "exact relay extent");
    COVER(length > remaining && remaining && result > 0 && (uint64_t)result == remaining);
    COVER(result > 0 && (uint64_t)result < want);
    COVER(result == -27 && !remaining);
    COVER(calls && result < 0);
    COVER(calls && !result);
    COVER(length == UINT64_MAX && result > 0);
#endif
    COVER(!remaining && !length && !result);
}
