#define _GNU_SOURCE
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

struct clone_args {
    uint64_t flags, pidfd, child_tid, parent_tid, exit_signal;
    uint64_t stack, stack_size, tls, set_tid, set_tid_size, cgroup;
};

enum {
    SHARED_THREAD = 0x50f00,
    SET_TLS = 0x80000,
    PARENT_SET_TID = 0x100000,
    CHILD_CLEAR_TID = 0x200000,
    CHILD_SET_TID = 0x1000000,
    DETACHED = 0x400000,
    FUTEX_WAIT = 0,
    STACK_SIZE = 65536,
    GUARD_SIZE = 4096,
};

static uint64_t tls_word = 0x123456789abcdef0;
static int parent_tid, child_tid, observed_tid;
static uintptr_t observed_stack;
static uint64_t observed_tls;

__attribute__((used)) static void clone3_child(uintptr_t sp, uint64_t tls, int tid) {
    observed_stack = sp;
    observed_tls = tls;
    int published = __atomic_load_n(&child_tid, __ATOMIC_RELAXED);
    __atomic_store_n(&observed_tid, published == tid ? tid : -1, __ATOMIC_RELEASE);
}

long call_clone3(const struct clone_args *args, unsigned long size);

#define STRINGIFY_VALUE(value) #value
#define STRINGIFY(value) STRINGIFY_VALUE(value)

/* The child starts on a new stack with its own TLS. Enter C from that stack. */
__asm__(".text\n"
        ".globl call_clone3\n"
        "call_clone3:\n"
#if defined(__x86_64__)
        "mov $" STRINGIFY(SYS_clone3) ", %eax\n"
        "syscall\n"
        "test %rax, %rax\n"
        "jnz 1f\n"
        "mov %rsp, %rdi\n"
        "mov %fs:0, %rsi\n"
        "mov $" STRINGIFY(SYS_gettid) ", %eax\n"
        "syscall\n"
        "mov %eax, %edx\n"
        "call clone3_child\n"
        "xor %edi, %edi\n"
        "mov $" STRINGIFY(SYS_exit) ", %eax\n"
        "syscall\n"
        "ud2\n"
#elif defined(__aarch64__)
        "mov x8, #" STRINGIFY(SYS_clone3) "\n"
        "svc #0\n"
        "cbnz x0, 1f\n"
        "mov x8, #" STRINGIFY(SYS_gettid) "\n"
        "svc #0\n"
        "mov x2, x0\n"
        "mov x0, sp\n"
        "mrs x1, tpidr_el0\n"
        "ldr x1, [x1]\n"
        "bl clone3_child\n"
        "mov x0, #0\n"
        "mov x8, #" STRINGIFY(SYS_exit) "\n"
        "svc #0\n"
        "brk #0\n"
#endif
        "1: ret\n");

int main(void) {
    static const char message[] = "guest clone3 threads and ABI passed\n";
    unsigned char *stack = mmap(NULL, STACK_SIZE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (stack == MAP_FAILED || mprotect(stack + GUARD_SIZE, STACK_SIZE - GUARD_SIZE, PROT_READ | PROT_WRITE) != 0) {
        return 9;
    }
    struct {
        struct clone_args args;
        uint64_t extension;
    } input = {{
        .flags = SHARED_THREAD | SET_TLS | PARENT_SET_TID | CHILD_SET_TID | CHILD_CLEAR_TID,
        .child_tid = (uintptr_t)&child_tid,
        .parent_tid = (uintptr_t)&parent_tid,
        .stack = (uintptr_t)stack,
        .stack_size = STACK_SIZE,
        .tls = (uintptr_t)&tls_word,
    }, 0};
    long short_result = call_clone3(&input.args, 63);
    if (short_result == -ENOSYS) return 77;
    if (short_result != -EINVAL || call_clone3(&input.args, 4097) != -E2BIG ||
        call_clone3(NULL, 64) != -EFAULT) return 10;

    input.extension = 1;
    if (call_clone3(&input.args, sizeof(input)) != -E2BIG) return 11;
    input.extension = 0;
    input.args.exit_signal = 17;
    if (call_clone3(&input.args, 64) != -EINVAL) return 12;
    input.args.exit_signal = 0;
    input.args.flags |= DETACHED;
    if (call_clone3(&input.args, 64) != -EINVAL) return 13;
    input.args.flags &= ~((uint64_t)DETACHED);
    input.args.stack_size = UINT64_MAX;
    if (call_clone3(&input.args, 64) != -EINVAL) return 14;
    input.args.stack_size = STACK_SIZE;
    if (parent_tid != 0 || child_tid != 0) return 15;

    const unsigned long sizes[] = {64, 80, sizeof(input.args), sizeof(input)};
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i) {
        parent_tid = -1;
        __atomic_store_n(&child_tid, -1, __ATOMIC_RELAXED);
        __atomic_store_n(&observed_tid, 0, __ATOMIC_RELAXED);
        long id = call_clone3(&input.args, sizes[i]);
        if (id <= 0 || id != parent_tid || id == syscall(SYS_gettid)) return 20 + (int)i;
        int current;
        while ((current = __atomic_load_n(&child_tid, __ATOMIC_ACQUIRE)) != 0) {
            if (syscall(SYS_futex, &child_tid, FUTEX_WAIT, current, NULL, NULL, 0) < 0 &&
                errno != EAGAIN && errno != EINTR) return 30 + (int)i;
        }
        if (__atomic_load_n(&observed_tid, __ATOMIC_ACQUIRE) != id ||
            observed_stack != (uintptr_t)(stack + STACK_SIZE) || observed_tls != tls_word) return 40 + (int)i;
    }
    if (munmap(stack, STACK_SIZE) != 0) return 49;
    return write(1, message, sizeof(message) - 1) == sizeof(message) - 1 ? 42 : 50;
}
