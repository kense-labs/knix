#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/sched.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

struct worker_abi {
    uint32_t architecture, clone, sigaction, sigpending, sigaltstack, sigreturn;
    uint32_t exit_call, mmap, mprotect, munmap, thread_flags, set_tls;
};

struct filter_slice {
    struct sock_filter *data;
    int64_t len;
};

_Static_assert(sizeof(struct worker_abi) == 12 * sizeof(uint32_t), "Linux syscall ABI layout");
_Static_assert(sizeof(struct sock_filter) == 8, "BPF instruction layout");
_Static_assert(offsetof(struct seccomp_data, nr) == 0 &&
               offsetof(struct seccomp_data, arch) == 4 &&
               offsetof(struct seccomp_data, args) == 16, "seccomp data layout");

#define KNIX_THREAD_FLAGS (CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM)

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

int32_t knix_worker_dup(int32_t fd, int32_t target) {
    return dup3(fd, target, O_CLOEXEC) < 0 ? -errno : 0;
}

void knix_worker_abi(struct worker_abi *abi) {
    *abi = (struct worker_abi){
#if defined(__aarch64__)
        AUDIT_ARCH_AARCH64,
#else
        AUDIT_ARCH_X86_64,
#endif
        SYS_clone, SYS_rt_sigaction, SYS_rt_sigpending, SYS_sigaltstack, SYS_rt_sigreturn,
        SYS_exit, SYS_mmap, SYS_mprotect, SYS_munmap, KNIX_THREAD_FLAGS, CLONE_SETTLS,
    };
}

static int limit_worker(uint64_t memory, uint64_t seconds) {
    const struct rlimit address_space = {memory, memory};
    const struct rlimit cpu_seconds = {seconds, seconds};
    const struct rlimit descriptors = {0, 0};
    if (setrlimit(RLIMIT_AS, &address_space) < 0 || setrlimit(RLIMIT_CPU, &cpu_seconds) < 0 ||
        setrlimit(RLIMIT_NOFILE, &descriptors) < 0) return -1;
    return 0;
}

_Noreturn void knix_worker_restrict(struct filter_slice filter, uint64_t address_space, uint64_t cpu_seconds) {
    struct sock_filter instructions[512];
    if (filter.len <= 0 || (uint64_t)filter.len > sizeof(instructions) / sizeof(*instructions)) _exit(125);
    memcpy(instructions, filter.data, (size_t)filter.len * sizeof(*instructions));
    struct sock_fprog program = {(unsigned short)filter.len, instructions};

    // Release K's data stacks and fault handlers before handing over the task.
    knix_worker_stop_runtime();
    const stack_t disabled = {.ss_flags = SS_DISABLE};
    if (sigaltstack(&disabled, NULL) < 0 || limit_worker(address_space, cpu_seconds) < 0 ||
        ptrace(PTRACE_TRACEME, 0, 0, 0) < 0 || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 ||
        prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program, 0, 0) < 0) _exit(125);
#if defined(__aarch64__)
    __asm__ volatile("brk #0\n\tudf #0");
#else
    __asm__ volatile("int3\n\tud2");
#endif
    __builtin_unreachable();
}
