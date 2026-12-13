#include "decimal.h"

void decimal(void) {
    uint8_t bytes[10], length, ok;
    uint32_t low, high;
    __CPROVER_assume(length <= 10 && low <= high && high <= 259290000U);
    uint32_t actual = parse(bytes, length, low, high, &ok);
    uint64_t value = 0;
    int decimal_only = length != 0;
    for (unsigned i = 0; i < length; ++i) {
        if (bytes[i] < '0' || bytes[i] > '9') {
            decimal_only = 0;
            break;
        }
        value = value * 10 + (bytes[i] - '0');
    }
    __CPROVER_assert(ok == (decimal_only && low <= value && value <= high), "exact interval");
    __CPROVER_assert(!ok || actual == value, "no truncation of accepted numbers");
#ifdef WITNESSES
    __CPROVER_cover(ok && actual == 259290000U);
    __CPROVER_cover(!ok && value == 259290001U && high == 259290000U && decimal_only);
    __CPROVER_cover(!ok && value > 4294967295ULL && decimal_only);
#endif
}
