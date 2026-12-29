#include "lock.c"

typedef struct { k_i32 e[MOUNT_LIMIT]; } Roots;
typedef struct { uint8_t read_only_g; } Mount;
typedef struct { struct { Mount e[MOUNT_LIMIT]; k_i64 len; } records_g; } Mounts;
typedef struct { Mounts *mounts_g; } Host;
typedef struct { k_i64 len; } Path;
#include "selection.h"

void check_selection(void) {
    Mounts mounts;
    Roots roots;
    Path rw;
    Path rw_dirs;
    uint8_t exclusive;
    k_i32 arch;
    k_i64 rc;
    k_i64 n = mounts.records_g.len;
    __CPROVER_assume(0 <= n && n <= MOUNT_LIMIT && rw.len >= 0 && rw_dirs.len >= 0 && exclusive <= 1);
    int first = -1;
    // Scan in reverse for an independent specification of the first writer.
    for (int i = MOUNT_LIMIT - 1; i >= 0; --i) {
        if (i < n) {
            __CPROVER_assume(roots.e[i] >= 0);
            if (!mounts.records_g.e[i].read_only_g) first = i;
        }
    }
    machine = arch;
    result = rc;
    int status = select_mount(&mounts, roots, rw, rw_dirs, exclusive);
    int supported = arch == 62 || arch == 183;
    int requested = rw.len != 0 || rw_dirs.len != 0;
    int issued = requested && first >= 0 && supported;
    __CPROVER_assert(calls == issued, "lock only for requested writable root");
    __CPROVER_assert(!issued || descriptor == (k_u64)roots.e[first], "first writable root descriptor");
    __CPROVER_assert(!issued || operation == (exclusive ? 6 : 5), "preserve requested mode");
    __CPROVER_assert(status == ((!requested || (issued && rc == 0)) ? 0 : 126), "workspace decision");
#ifdef WITNESSES
    __CPROVER_cover(n == MOUNT_LIMIT && first == MOUNT_LIMIT - 1 && issued && status == 0);
    __CPROVER_cover(n == MOUNT_LIMIT && first == -1 && requested && status == 126);
    __CPROVER_cover(n == 0 && requested && status == 126);
    __CPROVER_cover(first == 0 && !requested && !calls && status == 0);
    __CPROVER_cover(first > 0 && issued && rc == -11 && status == 126);
#endif
}
