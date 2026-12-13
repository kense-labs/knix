static unsigned seed;
static long long index0;
static int continued;
#include "transition.h"

void induction(void) {
    uint8_t byte, ok;
    uint32_t low, high;
    int64_t length, position;
    uint32_t prefix;
    seed = prefix;
    index0 = position;
    __CPROVER_assume(low <= high && high <= 259290000U);
    __CPROVER_assume(length > 0 && index0 >= 0 && index0 < length);
    __CPROVER_assume(seed <= high && (index0 != 0 || seed == 0));

    uint32_t empty = parse(&byte, 0, low, high, &ok);
    __CPROVER_assert(!ok && !empty, "empty rejected");
    continued = 0;
    uint32_t actual = transition(&byte, index0 + 1, low, high, &ok);
    int digit = byte >= 48 && byte <= 57;
    uint64_t exact = (uint64_t)seed * 10 + (digit ? byte - 48 : 0);
    int valid = digit && exact <= high;
    __CPROVER_assert(exact <= 2592900009ULL, "no narrowing overflow");
    __CPROVER_assert(continued == valid, "exact prefix continuation");
    __CPROVER_assert(valid ? actual == exact : actual == 0, "exact prefix value");
    __CPROVER_assert(!continued || actual <= high, "invariant retained");
    __CPROVER_assert(ok == (valid && exact >= low), "exact final acceptance");
    __CPROVER_assert(index0 + 1 <= length && length - (index0 + 1) < length - index0,
                     "strict progress");
    __CPROVER_assert(((uint64_t)high + 1) * 10 > high, "overflow rejection permanent");
#ifdef WITNESSES
    __CPROVER_cover(index0 == 0 && ok && actual == 0);
    __CPROVER_cover(index0 > 10 && continued && !ok);
    __CPROVER_cover(index0 > 4096 && ok && actual == 259290000U);
    __CPROVER_cover(index0 > 4096 && !continued && digit && exact == 259290001U);
    __CPROVER_cover(index0 > 10 && !continued && byte == 58);
    __CPROVER_cover(index0 == 9223372036854775806LL && ok);
#endif
}
