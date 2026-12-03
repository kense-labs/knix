#define _GNU_SOURCE
#include "startup.h"

#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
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

struct protection_window {
    uint32_t high;
    uint32_t start;
    uint32_t length;
};

static int map_image(const struct knix_startup *startup, const uint8_t *image,
                     struct protection_window *windows, size_t *window_count) {
    for (uint64_t i = 0; i < startup->count; ++i) {
        const struct knix_mapping *mapping = &startup->mappings[i];
        const uint64_t offset_into_page = mapping->address & 4095;
        const uint64_t aligned = mapping->address - offset_into_page;
        const uint64_t length = (offset_into_page + mapping->memory_size + 4095) & ~UINT64_C(4095);
        if (!length || mapping->file_offset < offset_into_page ||
            mapping->file_offset > startup->image_bytes ||
            mapping->file_size > startup->image_bytes - mapping->file_offset ||
            mapping->file_size > mapping->memory_size) return -1;
        void *destination = mmap((void *)(uintptr_t)aligned, (size_t)length,
                                 PROT_READ | PROT_WRITE,
                                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        if (destination == MAP_FAILED) return -1;
        if ((uintptr_t)destination != aligned) return -1;
        size_t prefix = mapping->file_size ? (size_t)offset_into_page : 0;
        memcpy(destination, image + mapping->file_offset - prefix,
               prefix + (size_t)mapping->file_size);
        int protection = 0;
        if (mapping->flags & 4) protection |= PROT_READ;
        if (mapping->flags & 2) protection |= PROT_WRITE;
        if (mapping->flags & 1) protection |= PROT_EXEC;
        if (mprotect(destination, (size_t)length, protection) < 0) return -1;
        if (protection == (PROT_READ | PROT_WRITE) &&
            aligned >> 32 == (aligned + length - 1) >> 32) {
            windows[(*window_count)++] = (struct protection_window){
                (uint32_t)(aligned >> 32), (uint32_t)aligned, (uint32_t)length
            };
        }
    }
    return 0;
}

static int prepare_backings(const struct knix_startup *startup, const uint8_t *bytes) {
    for (uint64_t i = 0; i < startup->file_count; ++i) {
        const struct knix_file *file = &startup->files[i];
        if (file->offset > startup->file_bytes ||
            file->length > startup->file_bytes - file->offset) return -1;
        int fd = memfd_create("knix-backing", MFD_CLOEXEC | MFD_ALLOW_SEALING);
        if (fd < 0) return -1;
        if (knix_write_all(fd, bytes + file->offset, (size_t)file->length) < 0 ||
            fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL) < 0) {
            return -1;
        }
        int target = KNIX_BACKING_FD + (int)i;
        if (fd != target) {
            if (dup3(fd, target, O_CLOEXEC) < 0 || close(fd) < 0) return -1;
        }
    }
    return 0;
}

static int prepare(struct protection_window *windows, size_t *window_count) {
    const int fd = 3;
    struct stat stat;
    if (fstat(fd, &stat) < 0 || stat.st_size < (off_t)sizeof(struct knix_startup) ||
        stat.st_size > (off_t)(sizeof(struct knix_startup) + KNIX_MAX_IMAGE +
                             KNIX_MAX_FILE_BYTES + 1024 * 1024)) return -1;
    const size_t length = (size_t)stat.st_size;
    const struct knix_startup *startup = mmap(NULL, length, PROT_READ, MAP_PRIVATE, fd, 0);
    if (startup == MAP_FAILED) return -1;
    if (prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) < 0 ||
        (uint64_t)getppid() != startup->parent) return -1;
    if (startup->count == 0 || startup->count > KNIX_MAX_SEGMENTS ||
        startup->file_count > KNIX_MAX_FILES ||
        startup->image_bytes > length - sizeof(*startup) ||
        startup->stack_bytes > length - sizeof(*startup) - startup->image_bytes ||
        startup->file_bytes != length - sizeof(*startup) - startup->image_bytes - startup->stack_bytes ||
        startup->stack_bytes > startup->stack_size ||
        startup->stack_pointer != startup->stack_base + startup->stack_size - startup->stack_bytes) {
        return -1;
    }

    const uint8_t *image = (const uint8_t *)(startup + 1);
    if (map_image(startup, image, windows, window_count) < 0) return -1;
    void *stack = mmap((void *)(uintptr_t)startup->stack_base, (size_t)startup->stack_size,
                       PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                       -1, 0);
    if (stack == MAP_FAILED || (uintptr_t)stack != startup->stack_base) return -1;
    memcpy((void *)(uintptr_t)startup->stack_pointer, image + startup->image_bytes,
           (size_t)startup->stack_bytes);
    if (prepare_backings(startup, image + startup->image_bytes + startup->stack_bytes) < 0) return -1;
    if (munmap((void *)startup, length) < 0 || close(fd) < 0) return -1;
    return 0;
}

static int limit_worker(void) {
    const struct rlimit address_space = {128 * 1024 * 1024, 128 * 1024 * 1024};
    const struct rlimit cpu_seconds = {6, 6};
    const struct rlimit descriptors = {0, 0};
    if (setrlimit(RLIMIT_AS, &address_space) < 0 ||
        setrlimit(RLIMIT_CPU, &cpu_seconds) < 0 ||
        setrlimit(RLIMIT_NOFILE, &descriptors) < 0) return -1;
    return 0;
}

static int restrict_worker(const struct protection_window *windows, size_t window_count) {
    enum { WINDOW_RULE_LENGTH = 10 };
    static const struct sock_filter syscall_filter[] = {
#if defined(__aarch64__)
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, UINT32_MAX, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
#else
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
#endif
        // Permit only a traced task in the existing thread group.
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone, 0, 8),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]) + 4),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, KNIX_THREAD_FLAGS, 1, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, KNIX_THREAD_FLAGS | CLONE_SETTLS, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_rt_sigaction, 4, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_rt_sigpending, 3, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_sigaltstack, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_rt_sigreturn, 1, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_exit, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_mmap, 3, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_mprotect, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_munmap, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]) + 4),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)(KNIX_ARENA_BASE >> 32), 1, 0),
        BPF_STMT(BPF_JMP | BPF_JA, 0),
    };
    static const struct sock_filter arena_filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, KNIX_ARENA_SIZE, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_ST, 0),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1]) + 4),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1])),
        BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, KNIX_ARENA_SIZE, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_MISC | BPF_TAX, 0),
        BPF_STMT(BPF_LD | BPF_MEM, 0),
        BPF_STMT(BPF_ALU | BPF_ADD | BPF_X, 0),
        BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, KNIX_ARENA_SIZE, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    // The only kernel operation outside the arena is making a range within
    // an originally writable ELF segment read-only.
    static const struct sock_filter image_prefix[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_mprotect, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2]) + 4),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PROT_READ, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1]) + 4),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1])),
        BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, KNIX_ARENA_SIZE, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_ST, 0),
    };
    struct sock_filter filter[sizeof(syscall_filter) / sizeof(syscall_filter[0]) +
                              sizeof(arena_filter) / sizeof(arena_filter[0]) +
                              sizeof(image_prefix) / sizeof(image_prefix[0]) +
                              KNIX_MAX_SEGMENTS * WINDOW_RULE_LENGTH + 1];
    size_t count = sizeof(syscall_filter) / sizeof(syscall_filter[0]);
    const size_t image_branch = count - 1;
    memcpy(filter, syscall_filter, sizeof(syscall_filter));
    memcpy(filter + count, arena_filter, sizeof(arena_filter));
    count += sizeof(arena_filter) / sizeof(arena_filter[0]);
    filter[image_branch].k = (uint32_t)(count - image_branch - 1);
    memcpy(filter + count, image_prefix, sizeof(image_prefix));
    count += sizeof(image_prefix) / sizeof(image_prefix[0]);
    for (size_t i = 0; i < window_count; ++i) {
        const struct protection_window *window = &windows[i];
        const struct sock_filter range[WINDOW_RULE_LENGTH] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]) + 4),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, window->high, 0, 8),
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
            BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, window->start, 0, 6),
            BPF_STMT(BPF_ALU | BPF_SUB | BPF_K, window->start),
            BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, window->length, 4, 0),
            BPF_STMT(BPF_LDX | BPF_W | BPF_MEM, 0),
            BPF_STMT(BPF_ALU | BPF_ADD | BPF_X, 0),
            BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, window->length, 1, 0),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
        memcpy(filter + count, range, sizeof(range));
        count += WINDOW_RULE_LENGTH;
    }
    filter[count++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);
    struct sock_fprog program = {(unsigned short)count, filter};
    return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program, 0, 0);
}

int main(void) {
    struct protection_window windows[KNIX_MAX_SEGMENTS];
    size_t window_count = 0;
    if (prepare(windows, &window_count) < 0 || limit_worker() < 0 ||
        ptrace(PTRACE_TRACEME, 0, 0, 0) < 0 ||
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 ||
        restrict_worker(windows, window_count) < 0) return 125;
#if defined(__aarch64__)
    __asm__ volatile("brk #0\n\tudf #0");
#else
    __asm__ volatile("int3\n\tud2");
#endif
    __builtin_unreachable();
}
