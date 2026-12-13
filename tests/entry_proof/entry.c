#include "generated.h"
#include "decision.h"

#ifdef WITNESSES
#define COVER(c) __CPROVER_cover(c)
#else
#define COVER(c) ((void)0)
#endif

void entry(void) {
    LoadPlan candidate, result;
    uint8_t entryless;
    unsigned n = candidate.segments_g.len;
    uint64_t pc = candidate.entry_g.value_g;
    __CPROVER_assume(n <= 32 && entryless <= 1);
    int found = 0, end = 0;
#ifdef WITNESSES
    int prior = 0;
#endif
    for (unsigned i = 0; i < n; i++) {
        LoadSegment s = candidate.segments_g.e[i];
        uint64_t start = s.address_g.value_g;
        unsigned __int128 limit = (unsigned __int128)start + s.memory_size_g;
        // Postconditions of add_segment. No ordering or disjointness needed.
        __CPROVER_assume(start >= 65536 && s.memory_size_g > 0 && limit <= (1ULL << 47));
        if (s.permissions_g & 1) {
#ifdef WITNESSES
            if (i < 31) prior |= start <= pc && pc < limit;
#endif
            found |= start <= pc && pc < limit;
            end |= pc == limit;
        }
    }
    uint64_t previous = result.entry_g.value_g;
    k_i64 rc = decide(candidate, entryless, &result);
    __CPROVER_assert(rc == (n == 0 || (!entryless && !found)), "exact entry admission");
    __CPROVER_assert(result.entry_g.value_g == (rc ? previous : pc), "entry committed only on success");
    COVER(!rc && !entryless && n == 32 && !prior && (candidate.segments_g.e[31].address_g.value_g == pc));
    COVER(rc && end && n == 1 && !entryless);
    COVER(!rc && entryless && !found);
    COVER(rc && entryless && n == 0);
}
