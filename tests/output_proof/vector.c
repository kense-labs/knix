#include <stdint.h>
typedef uint64_t k_u64, *r_u64;
typedef int64_t k_i64;
#define K_RANGE(v, ...) (v)
#define K_RANGE_U(v, ...) (v)
#define CHECK(x, label) __CPROVER_assert(x, label)
#define k_ovf(...) CHECK(0, "sum fits")
#define k_file71 0
#define k_file16 0
#ifdef WITNESSES
#define COVER(x) __CPROVER_cover(x)
#else
#define COVER(x) ((void)0)
#endif
static int advance;
#ifdef WIN_MODEL
typedef struct { k_u64 e[2]; } a2_u64;
typedef struct { k_u64 value_g; } knix_execution_GuestAddress_g14;
typedef void *r_knix_execution_GuestMemory_g14;
static k_u64 readable, head, stream, record, dest, bytes;
static unsigned headers, copies;
#define knix_execution_accessible_g14_564(m,a,p) readable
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
    head = address;
    stream = words[0];
    record = words[1];
    return address;
}
static void payload(k_u64 address, k_u64 n) {
    ++copies;
    dest = address;
    bytes = n;
}
#else
static k_i64 response;
static k_u64 offered;
static unsigned calls;
static k_i64 relay(k_u64 amount) {
    ++calls;
    offered = amount;
    return response;
}
#endif
#include "meter.h"

void meter(void) {
    k_u64 limit, used, length, fd;
    k_i64 prior;
    __CPROVER_assume(limit >= 1048576 && limit <= 67108864 && used <= limit);
    __CPROVER_assume(prior >= 0 && (k_u64)prior <= used);
    __CPROVER_assume(fd == 1 || fd == 2);
    k_u64 left = limit - used;
#ifdef WIN_MODEL
    k_u64 available;
    readable = available;
    k_u64 quota = used;
    k_u64 n = left > 16 ? left - 16 : 0;
    if (n > length) n = length;
    if (n > available) n = available;
    k_i64 result = !length ? 0 : left <= 16 ? -27 : !available ? -14 : (k_i64)n;
    k_u64 debit = n ? n + 16 : 0;
#else
    k_u64 quota = left;
    k_u64 want = length < left ? length : left;
    k_i64 reply;
    __CPROVER_assume(reply <= (k_i64)want && reply <= 65536);
    response = reply;
    k_i64 result = !length ? 0 : !left ? -27 : reply;
    k_u64 debit = result > 0 ? (k_u64)result : 0;
#endif
    k_i64 actual = step(prior, &quota, limit, length, fd);
#ifdef WIN_MODEL
    CHECK(headers == !!n && copies == !!n, "record count");
    CHECK(!n || (head == used && stream == fd && record == n &&
                 dest == used + 16 && bytes == n), "vector record");
    k_u64 next = quota;
#else
    CHECK(calls == !!want && offered == want, "bounded request");
    k_u64 next = limit - quota;
#endif
    CHECK(next == used + debit && next <= limit, "quota invariant");
    CHECK(actual == (result < 0 ? (prior ? prior : result) : prior + result), "partial total");
    CHECK(advance == (result >= 0 && (k_u64)result == length), "continue only on full span");
    CHECK(actual < 0 || (k_u64)actual <= next, "inductive bound");
    COVER(prior == 0 && result < 0);
    COVER(prior > 0 && result == -27);
    COVER(prior > 0 && result == -14);
    COVER(prior > 0 && result > 0 && !advance);
    COVER(prior > 0 && result > 0 && advance);
    COVER(advance && !length && left == 0);
    COVER(prior == 0 && result > 0 && next == limit);
}
