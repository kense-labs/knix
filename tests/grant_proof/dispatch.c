#include <stdint.h>
#include <string.h>

// Summary of the separately checked decimal parser. Values above UINT32_MAX
// can use UINT32_MAX because every ceiling is below it.
static uint32_t amount, floor_seen, ceiling_seen;
static uint8_t digits;
static unsigned calls;
static uint8_t token;

static uint32_t knix_limit_calls_parse_bounded_u32_g16(void *text, int64_t length,
        uint32_t low, uint32_t high, uint8_t *ok) {
    __CPROVER_assert(text == &token && length == 1, "uses supplied value slice");
    ++calls;
    floor_seen = low;
    ceiling_seen = high;
    *ok = digits && low <= amount && amount <= high;
    return digits && amount <= high ? amount : 0;
}

#include "dispatch.h"

static int equal(const uint8_t *key, int64_t n, const char *literal, size_t len) {
    if (n != (int64_t)len) return 0;
    for (size_t i = 0; i < len; ++i)
        if (key[i] != (uint8_t)literal[i]) return 0;
    return 1;
}

void grants(void) {
    uint8_t key[15], decimal;
    int64_t n;
    uint32_t value;
    Grant original;
    __CPROVER_assume(n >= 0 && decimal <= 1);
    amount = value;
    digits = decimal;
    calls = 0;
    Grant result = original, expected = original;
    int recognized = 0, accepted = 0;
    uint32_t lo = 0, hi = 0;
    int actual = dispatch(&result, (sl_u8){key, n}, (sl_u8){&token, 1});
#define OPTION(name, field, low, high) do { \
    if (equal(key, n, name, sizeof(name)-1)) { \
        recognized = 1; lo = low; hi = high; \
        accepted = decimal && lo <= value && value <= hi; \
        if (accepted) expected.field = value; \
        WITNESS(accepted && value == high); \
    } \
} while (0)
#ifdef WITNESSES
#define WITNESS(x) __CPROVER_cover(x)
#else
#define WITNESS(x) ((void)0)
#endif
    OPTION("--rlimit-nice", nice_g, 0, 40);
    OPTION("--rlimit-rtprio", realtime_g, 0, 99);
    OPTION("--mem-limit", mem_limit_mb_g, 1, 2047);
    OPTION("--max-fds", max_fds_g, 8, 256);
    OPTION("--max-procs", max_procs_g, 1, 64);
    OPTION("--timeout", timeout_ms_g, 100, 259290000);
    OPTION("--output-limit", output_limit_mb_g, 1, 64);
    WITNESS(recognized && !decimal);
    WITNESS(recognized && decimal && value < lo);
    WITNESS(recognized && decimal && value > hi);
    WITNESS(!recognized && n == 9);
    WITNESS(!recognized && n > 15);
    __CPROVER_assert(calls == (unsigned)recognized, "exact option matching");
    __CPROVER_assert(!recognized || (floor_seen == lo && ceiling_seen == hi), "correct interval");
    __CPROVER_assert(actual == accepted, "exact acceptance");
    __CPROVER_assert(result.nice_g == expected.nice_g && result.realtime_g == expected.realtime_g &&
        result.deadline_g == expected.deadline_g && result.mem_limit_mb_g == expected.mem_limit_mb_g &&
        result.max_fds_g == expected.max_fds_g && result.max_procs_g == expected.max_procs_g &&
        result.timeout_ms_g == expected.timeout_ms_g && result.output_limit_mb_g == expected.output_limit_mb_g &&
        result.unbounded_timeout_g == expected.unbounded_timeout_g,
        "exact grant update");
}
