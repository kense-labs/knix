#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <unistd.h>

struct filter_slice {
    struct sock_filter *data;
    int64_t len;
};

_Static_assert(sizeof(struct sock_filter) == 8, "BPF instruction layout");
_Static_assert(sizeof(rlim_t) == 8 && RLIMIT_CPU == 0 && RLIMIT_NOFILE == 7 && RLIMIT_AS == 9,
               "K resource limit ABI");
_Static_assert(O_CLOEXEC == 0x80000, "K descriptor flags");
_Static_assert(offsetof(struct seccomp_data, nr) == 0 &&
               offsetof(struct seccomp_data, arch) == 4 &&
               offsetof(struct seccomp_data, args) == 16, "seccomp data layout");

void knix_worker_stop_runtime(void);

int32_t knix_worker_set_parent_death_signal(int32_t signal_number) {
    return prctl(PR_SET_PDEATHSIG, signal_number, 0, 0, 0);
}

int64_t knix_worker_source_size(int32_t fd) {
    struct stat stat;
    return fstat(fd, &stat) < 0 ? -errno : stat.st_size;
}

int64_t knix_worker_read_header(int32_t fd, void *header, uint64_t offset, uint64_t size) {
    ssize_t count = pread(fd, (uint8_t *)header + offset, size, offset);
    return count < 0 ? -errno : count;
}

int64_t knix_worker_read_pages(int32_t fd, uint64_t address, uint64_t offset, uint64_t size) {
    ssize_t count = pread(fd, (void *)(uintptr_t)address, size, offset);
    return count < 0 ? -errno : count;
}

uint64_t knix_worker_reserve_pages(uint64_t address, uint64_t length) {
    return (uintptr_t)mmap((void *)(uintptr_t)address, length, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
}

int32_t knix_worker_protect_pages(uint64_t address, uint64_t length, uint32_t protection) {
    return mprotect((void *)(uintptr_t)address, length, (int)protection);
}

int64_t knix_worker_copy_backing(int32_t target, int32_t source, uint64_t offset, uint64_t size) {
    off_t position = (off_t)offset;
    ssize_t count = sendfile(target, source, &position, size);
    return count < 0 ? -errno : count;
}

uint32_t knix_worker_architecture(void) {
#if defined(__aarch64__)
    return AUDIT_ARCH_AARCH64;
#elif defined(__x86_64__)
    return AUDIT_ARCH_X86_64;
#else
#error Knix bootstrap requires AArch64 or x86-64
#endif
}

int32_t knix_worker_set_limit(int32_t resource, uint64_t limit) {
    const struct rlimit limits = {limit, limit};
    return setrlimit(resource, &limits);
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
