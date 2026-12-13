typedef long long Generation;
typedef __CPROVER_bool Flag;

static Flag permitted(Generation previous, Generation generation,
                      Flag same, Flag initial, Flag revoked, Flag withdrawal) {
#include "decision.h"
}

void check_publication(void) {
    // The request has committed approval g. A second writer may finish
    // before the publication transaction begins, or it may roll back.
    Generation g, other;
    Flag withdrawal, same, commit, valid_schema, target_matches, expired;
    Flag complete, rename_succeeds, crash_before, crash_after;
    Flag file_sync, staging_sync, parent_sync;
    __CPROVER_assume(g > 0 && other > 0);
    __CPROVER_assume(!withdrawal || !same);
    Flag accepted = permitted(g, other, same, 0, 0, withdrawal);
    Flag changed = accepted && commit;
    Generation current = changed ? other : g;
    Flag approved = !(changed && withdrawal);
    Flag digest_matches = !changed || same;
    Flag current_ok = valid_schema && target_matches && current == g &&
                      approved && digest_matches && !expired;

    // Assume a private staging tree, serialized state transaction and
    // atomic no-replace rename. Crash after rename can lose acknowledgment.
    Flag visible = complete && file_sync && staging_sync && !crash_before && current_ok && rename_succeeds;
    Flag acknowledged = visible && parent_sync && !crash_after;
    Flag superseded = commit && (other > g || (other == g && withdrawal));
    __CPROVER_assert(!visible || !superseded, "no superseded publication");
    __CPROVER_assert(!visible || (valid_schema && target_matches && !expired), "valid decision required");
    __CPROVER_assert(!visible || (complete && !crash_before), "no partial publication");
    __CPROVER_assert(!acknowledged || visible, "acknowledged publication visible");
    __CPROVER_assert(!visible || (current == g && digest_matches && approved), "recovery sees matching approval");
    __CPROVER_assert(current_ok == (valid_schema && target_matches && !expired && !superseded),
                     "failed or rolled back writer does not revoke");
    __CPROVER_assert(!visible || (file_sync && staging_sync), "no rename before staging sync");
    __CPROVER_assert(!acknowledged || parent_sync, "no success after parent sync failure");
#ifdef WITNESSES
    __CPROVER_cover(complete && !file_sync && current_ok && rename_succeeds && !visible);
    __CPROVER_cover(file_sync && !staging_sync && complete && current_ok && rename_succeeds && !visible);
    __CPROVER_cover(visible && !parent_sync && !crash_after && !acknowledged);
    __CPROVER_cover(changed && withdrawal && other == g && !visible && complete && file_sync && staging_sync && rename_succeeds && !crash_before);
    __CPROVER_cover(changed && !withdrawal && other > g && !current_ok);
    __CPROVER_cover(!commit && withdrawal && other > g && acknowledged);
    __CPROVER_cover(visible && crash_after && !acknowledged);
    __CPROVER_cover(current_ok && crash_before && !visible);
#endif
}
