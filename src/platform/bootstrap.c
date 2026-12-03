#define _GNU_SOURCE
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

_Static_assert(sizeof(struct sock_filter) == 8, "BPF instruction layout");
_Static_assert(BPF_MAXINSNS == 4096 && sizeof(struct sock_fprog) == 16 &&
               offsetof(struct sock_fprog, len) == 0 && sizeof(((struct sock_fprog *)0)->len) == 2 &&
               offsetof(struct sock_fprog, filter) == 8, "K filter program ABI");
_Static_assert(PTRACE_TRACEME == 0, "K bootstrap ptrace request");
_Static_assert(sizeof(off_t) == 8 && sizeof(struct rlimit) == 16 && offsetof(struct rlimit, rlim_max) == 8 &&
               RLIMIT_CPU == 0 && RLIMIT_NOFILE == 7 && RLIMIT_AS == 9,
               "K resource limit ABI");
_Static_assert(O_CLOEXEC == 0x80000, "K descriptor flags");
_Static_assert(PROT_READ == 1 && PROT_WRITE == 2 && MAP_PRIVATE == 2 && MAP_ANONYMOUS == 0x20 &&
               MAP_FIXED_NOREPLACE == 0x100000 && PR_SET_PDEATHSIG == 1, "K startup syscall arguments");
_Static_assert(sizeof(stack_t) == 24 && offsetof(stack_t, ss_sp) == 0 && offsetof(stack_t, ss_flags) == 8 &&
               offsetof(stack_t, ss_size) == 16 && SS_DISABLE == 2, "K alternate signal stack ABI");
_Static_assert(PR_SET_SECCOMP == 22 && SECCOMP_MODE_FILTER == 2, "K seccomp installation arguments");
_Static_assert(offsetof(struct seccomp_data, nr) == 0 &&
               offsetof(struct seccomp_data, arch) == 4 &&
               offsetof(struct seccomp_data, args) == 16, "seccomp data layout");

#if defined(__aarch64__)
_Static_assert(SYS_pread64 == 67 && SYS_sendfile == 71 && SYS_prlimit64 == 261 && SYS_prctl == 167 &&
               SYS_mmap == 222 && SYS_mprotect == 226 && SYS_sigaltstack == 132, "K AArch64 startup syscall numbers");
#elif defined(__x86_64__)
_Static_assert(SYS_pread64 == 17 && SYS_sendfile == 40 && SYS_prlimit64 == 302 && SYS_prctl == 157 &&
               SYS_mmap == 9 && SYS_mprotect == 10 && SYS_sigaltstack == 131, "K x86-64 startup syscall numbers");
#else
#error Knix bootstrap requires AArch64 or x86-64
#endif

_Noreturn void knix_worker_breakpoint(void) {
#if defined(__aarch64__)
    __asm__ volatile("brk #0\n\tudf #0");
#else
    __asm__ volatile("int3\n\tud2");
#endif
    __builtin_unreachable();
}
