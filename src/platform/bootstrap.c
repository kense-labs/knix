#define _GNU_SOURCE
#include "startup.h"

#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>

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

enum { INPUT_FD = 3, SEALS = F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL };

void knix_worker_stop_runtime(void);

uint64_t knix_worker_parent(void) {
    if (prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) < 0) return 0;
    return (uint64_t)getppid();
}

int64_t knix_worker_read(struct knix_startup *startup, uint64_t *image, uint64_t maximum_payload) {
    int seals = fcntl(INPUT_FD, F_GET_SEALS);
    struct stat stat;
    if (seals < 0 || (seals & SEALS) != SEALS || fstat(INPUT_FD, &stat) < 0 ||
        stat.st_size < (off_t)sizeof(*startup) ||
        (uint64_t)stat.st_size - sizeof(*startup) > maximum_payload) {
        return -1;
    }
    void *mapping = mmap(NULL, (size_t)stat.st_size, PROT_READ, MAP_PRIVATE, INPUT_FD, 0);
    if (mapping == MAP_FAILED) return -1;
    memcpy(startup, mapping, sizeof(*startup));
    *image = (uintptr_t)mapping + sizeof(*startup);
    return stat.st_size - (off_t)sizeof(*startup);
}

int32_t knix_worker_release(uint64_t image, int64_t length) {
    const size_t header = sizeof(struct knix_startup);
    if (munmap((void *)((uintptr_t)image - header), header + (size_t)length) < 0 || close(INPUT_FD) < 0) return -1;
    return 0;
}

int32_t knix_worker_map(uint64_t address, uint64_t length, uint32_t protection,
                        uint64_t destination, uint64_t source, uint64_t bytes) {
    void *mapping = mmap((void *)(uintptr_t)address, (size_t)length, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (mapping == MAP_FAILED || (uintptr_t)mapping != address) return -1;
    if (bytes) memcpy((void *)(uintptr_t)destination, (const void *)(uintptr_t)source, (size_t)bytes);
    return mprotect(mapping, (size_t)length, (int)protection);
}

int32_t knix_worker_backing(int32_t id, uint64_t source, uint64_t bytes) {
    int fd = memfd_create("knix-backing", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (fd < 0) return -1;
    if (knix_write_all(fd, (const void *)(uintptr_t)source, (size_t)bytes) < 0 ||
        fcntl(fd, F_ADD_SEALS, SEALS) < 0) return -1;
    int target = KNIX_BACKING_FD + id;
    if (fd != target && (dup3(fd, target, O_CLOEXEC) < 0 || close(fd) < 0)) return -1;
    return 0;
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
