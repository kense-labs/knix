#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

struct filter_slice {
    struct sock_filter *data;
    int64_t len;
};

_Static_assert(sizeof(struct sock_filter) == 8, "BPF instruction layout");
_Static_assert(sizeof(off_t) == 8 && sizeof(struct rlimit) == 16 && offsetof(struct rlimit, rlim_max) == 8 &&
               RLIMIT_CPU == 0 && RLIMIT_NOFILE == 7 && RLIMIT_AS == 9,
               "K resource limit ABI");
_Static_assert(O_CLOEXEC == 0x80000, "K descriptor flags");
_Static_assert(PROT_READ == 1 && PROT_WRITE == 2 && MAP_PRIVATE == 2 && MAP_ANONYMOUS == 0x20 &&
               MAP_FIXED_NOREPLACE == 0x100000 && PR_SET_PDEATHSIG == 1, "K startup syscall arguments");
_Static_assert(offsetof(struct seccomp_data, nr) == 0 &&
               offsetof(struct seccomp_data, arch) == 4 &&
               offsetof(struct seccomp_data, args) == 16, "seccomp data layout");

void knix_worker_stop_runtime(void);

#if defined(__aarch64__)
_Static_assert(SYS_pread64 == 67 && SYS_sendfile == 71 && SYS_prlimit64 == 261 && SYS_prctl == 167 &&
               SYS_mmap == 222 && SYS_mprotect == 226, "K AArch64 startup syscall numbers");
#elif defined(__x86_64__)
_Static_assert(SYS_pread64 == 17 && SYS_sendfile == 40 && SYS_prlimit64 == 302 && SYS_prctl == 157 &&
               SYS_mmap == 9 && SYS_mprotect == 10, "K x86-64 startup syscall numbers");
#else
#error Knix bootstrap requires AArch64 or x86-64
#endif

int64_t knix_worker_syscall(uint32_t number, uint64_t first, uint64_t second, uint64_t third,
                            uint64_t fourth, uint64_t fifth, uint64_t sixth) {
    long result = syscall(number, first, second, third, fourth, fifth, sixth);
    return result == -1 ? -errno : result;
}

_Noreturn void knix_worker_restrict(struct filter_slice filter) {
    if (filter.len <= 0 || filter.len > BPF_MAXINSNS) _exit(125);
    struct sock_fprog program = {(unsigned short)filter.len, filter.data};

    // Release K's data stacks and fault handlers before handing over the task.
    knix_worker_stop_runtime();
    const stack_t disabled = {.ss_flags = SS_DISABLE};
    if (sigaltstack(&disabled, NULL) < 0 || ptrace(PTRACE_TRACEME, 0, 0, 0) < 0 ||
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 ||
        prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program, 0, 0) < 0) _exit(125);
#if defined(__aarch64__)
    __asm__ volatile("brk #0\n\tudf #0");
#else
    __asm__ volatile("int3\n\tud2");
#endif
    __builtin_unreachable();
}
