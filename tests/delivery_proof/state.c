typedef long long Generation;
typedef __CPROVER_bool Flag;

static Flag permitted(Generation previous, Generation generation,
                      Flag same, Flag initial, Flag revoked, Flag withdrawal) {
#include "decision.h"
}

// high is the largest committed withdrawal generation so far, or zero.
static Flag invariant(Generation floor, Flag initial, Flag revoked, Generation high) {
    return floor > 0 && high >= 0 && high <= floor &&
           (!initial || high == 0) && (revoked == (high == floor));
}

void check_state(void) {
    Generation floor, g, later;
    Flag same, initial, revoked, withdrawal, same_later;
    __CPROVER_assume(floor > 0 && g > 0 && later > 0);
    __CPROVER_assume(!(initial && revoked));
    Flag ok = permitted(floor, g, same, initial, revoked, withdrawal);
    Flag at_floor = initial || (revoked ? (same && withdrawal) : (same || withdrawal));
    __CPROVER_assert(ok == (g > floor || (g == floor && at_floor)), "exact update rule");
    __CPROVER_assert(!ok || g >= floor, "older decisions never accepted");
    __CPROVER_assert(g <= floor || ok, "newer decision accepted");
    __CPROVER_assert(!revoked || withdrawal || !ok || g > floor, "no equal generation reinstatement");
    __CPROVER_assert(!ok || initial || withdrawal || g != floor || same, "no conflicting approval");
    Flag next_ok = permitted(g, later, same_later, 0, withdrawal, 0);
    __CPROVER_assert(!(ok && withdrawal && next_ok) || later > g, "post-withdrawal approval strictly newer");

    // Induct over arbitrary histories, with atomic commit or rollback.
    Generation high;
    Flag commit;
    __CPROVER_assert(invariant(floor, 1, 0, 0), "initialized history");
    __CPROVER_assume(invariant(floor, initial, revoked, high));
    Flag write = ok && commit;
    Generation stored = write ? g : floor;
    Flag stored_initial = !write && initial;
    Flag stored_revoked = write ? withdrawal : revoked;
    Generation next_high = write && withdrawal && g > high ? g : high;
    __CPROVER_assert(invariant(stored, stored_initial, stored_revoked, next_high),
                     "withdrawal history preserved");
    __CPROVER_assert(!ok || withdrawal || g > high, "approval exceeds every prior withdrawal");
    __CPROVER_assert(!write || stored >= floor, "persisted generation monotonic");
    __CPROVER_assert(write || (stored == floor && stored_initial == initial &&
                     stored_revoked == revoked && next_high == high), "rollback preserves history");
#ifdef WITNESSES
    __CPROVER_cover(high > 0 && high < floor && write && !withdrawal && g == floor);
    __CPROVER_cover(high == floor && !ok && !withdrawal && g == high);
    __CPROVER_cover(high > 0 && ok && !commit && g > floor && withdrawal);
    __CPROVER_cover(high > 0 && high < floor && write && withdrawal && g == floor);

    __CPROVER_cover(ok && initial && g == floor && !withdrawal);
    __CPROVER_cover(ok && !initial && !revoked && withdrawal && g == floor);
    __CPROVER_cover(ok && revoked && withdrawal && g == floor && same);
    __CPROVER_cover(!ok && revoked && !withdrawal && g == floor);
    __CPROVER_cover(!ok && g < floor);
    __CPROVER_cover(ok && withdrawal && next_ok && later > g);
#endif
}
