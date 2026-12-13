typedef unsigned char uint8_t;
typedef int k_i32;
typedef unsigned k_u32;
typedef long long int64_t, k_i64;
typedef unsigned long long k_u64;
#define K_UNREACHABLE(...) __CPROVER_assert(0, "unreachable")
#define K_RANGE(x, ...) (x)

static k_i32 machine;
static k_i64 result;
static k_u32 calls, number;
static k_u64 descriptor, operation;
static k_i32 knix_linux_machine(void) { return machine; }
static k_i64 knix_linux_syscall(k_u32 nr, k_u64 fd, k_u64 op,
                               k_u64 a, k_u64 b, k_u64 c, k_u64 d) {
    calls++;
    number = nr;
    descriptor = fd;
    operation = op;
    return result;
}
#include "lock.h"

void check_lock(void) {
    k_i32 arch, fd;
    k_i64 rc;
    uint8_t exclusive;
    __CPROVER_assume(fd >= 0 && exclusive <= 1);
    machine = arch;
    result = rc;
    int status = acquire(fd, exclusive);
    int allowed = status == 0;
    int supported = arch == 62 || arch == 183;
    __CPROVER_assert(calls == supported, "one call on supported architectures only");
    __CPROVER_assert(!supported || number == (arch == 62 ? 73 : 32), "native flock number");
    __CPROVER_assert(!supported || descriptor == (k_u64)fd, "same mount descriptor");
    __CPROVER_assert(!supported || operation == (exclusive ? 6 : 5), "nonblocking lock mode");
    __CPROVER_assert(allowed == (supported && rc == 0), "only successful lock admits");
    __CPROVER_assert(allowed || status == 126, "denial returns 126");
#ifdef WITNESSES
    __CPROVER_cover(arch == 62 && allowed && exclusive);
    __CPROVER_cover(arch == 183 && allowed && !exclusive);
    __CPROVER_cover(supported && !allowed && rc == -11);
    __CPROVER_cover(!supported && !allowed);
#endif
}
