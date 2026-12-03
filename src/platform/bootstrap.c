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

uint64_t knix_worker_parent(void) {
    if (prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) < 0) return 0;
    return (uint64_t)getppid();
}

int64_t knix_worker_read(int32_t fd, void *startup, int64_t header_bytes,
                         uint64_t *address, uint64_t maximum_payload) {
    struct stat stat;
    if (header_bytes <= 0 || fstat(fd, &stat) < 0 || stat.st_size < header_bytes ||
        (uint64_t)(stat.st_size - header_bytes) > maximum_payload) return -1;
    void *mapping = mmap(NULL, (size_t)stat.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (mapping == MAP_FAILED) return -1;
    memcpy(startup, mapping, (size_t)header_bytes);
    *address = (uintptr_t)mapping;
    return stat.st_size - header_bytes;
}

int32_t knix_worker_unmap(uint64_t address, int64_t length) {
    return munmap((void *)(uintptr_t)address, (size_t)length);
}

int32_t knix_worker_map(uint64_t address, uint64_t length, uint32_t protection,
                        uint64_t destination, uint64_t source, uint64_t bytes) {
    void *mapping = mmap((void *)(uintptr_t)address, (size_t)length, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (mapping == MAP_FAILED || (uintptr_t)mapping != address) return -1;
    if (bytes) memcpy((void *)(uintptr_t)destination, (const void *)(uintptr_t)source, (size_t)bytes);
    return mprotect(mapping, (size_t)length, (int)protection);
}

int64_t knix_worker_write_backing(int32_t fd, uint64_t source, uint64_t bytes) {
    ssize_t count = write(fd, (const void *)(uintptr_t)source, (size_t)bytes);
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
