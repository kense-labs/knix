import std;
import os;

fn alias(name: const u8[:], target: const u8[:]) {
    write_stdout(str(".globl SYMBOL(", name, ")\nSYMBOL(", name, "):\nTAIL SYMBOL(", target, ")\n"));
}

fn main() {
    write_stdout("""
        #if defined(__APPLE__)
        #define PREFIX(name) _##name
        #define SYMBOL(name) PREFIX(name)
        #define ERRNO __error
        #define MONOTONIC_CLOCK 6
        #else
        #define SYMBOL(name) name
        #define ERRNO __errno_location
        #define MONOTONIC_CLOCK 1
        #endif
        #if defined(__x86_64__)
        #define TAIL jmp
        #elif defined(__aarch64__) || defined(__arm64__)
        #define TAIL b
        #else
        #error Unsupported partition test host
        #endif

        .text
        .globl SYMBOL(knix_test_clock_id)
        SYMBOL(knix_test_clock_id):
        #if defined(__x86_64__)
            movl $MONOTONIC_CLOCK, %eax
        #else
            mov w0, #MONOTONIC_CLOCK
        #endif
            ret

        .globl SYMBOL(knix_partition_runtime_start)
        SYMBOL(knix_partition_runtime_start):
        #if defined(__x86_64__)
            orq 8(%rsp), %r9
            jne 1f
            ret
        1:  ud2
        #else
            orr x2, x5, x6
            cbnz x2, 1f
            ret
        1:  brk #0
        #endif

        .globl SYMBOL(knix_test_errno)
        SYMBOL(knix_test_errno):
        #if defined(__x86_64__)
            subq $8, %rsp
            call SYMBOL(ERRNO)
            movl (%rax), %eax
            addq $8, %rsp
            ret
        #else
            str x30, [sp, #-16]!
            bl SYMBOL(ERRNO)
            ldr w0, [x0]
            ldr x30, [sp], #16
            ret
        #endif

        """);
    alias("knix_test_map", "mmap");
    alias("knix_test_unmap", "munmap");
    alias("knix_test_copy", "memcpy");
    alias("knix_test_poll", "poll");
    alias("knix_test_read", "read");
    alias("knix_test_write", "write");
    alias("knix_test_clock", "clock_gettime");
    alias("k_idxfail", "abort");
    alias("k_panic", "abort");
    write_stdout("#if !defined(__APPLE__)\n.section .note.GNU-stack,\"\",%progbits\n#endif\n");
}
