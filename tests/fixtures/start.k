import os;

fn main() {
    // This adapter starts a fixed-storage K program inside a Linux ELF fixture.
    // k_init needs one zeroed allocation even if the program declares no stacks.
    write_stdout("""
        #if defined(__aarch64__)
        .file "start.S"
        #endif
        #include "runtime_version.h"
        #define START_NAME(version) k_rt_start_##version
        #define START(version) START_NAME(version)

        #if !defined(KNIX_FIXTURE_LIBC)
        .data
        .balign 16
        .Lallocation:
            .zero 256
        .Lallocated:
            .byte 0
        #endif

        .text
        .globl START(KNIX_K_RUNTIME_VERSION), k_panic
        .weak k_abort, k_idxfail
        .set k_abort, k_panic
        .set k_idxfail, k_panic
        #if defined(__x86_64__)
        #if defined(KNIX_FIXTURE_LIBC)
        .globl main, knix_fixture_errno, knix_fixture_errno_address, knix_fixture_copy_memory
        .globl knix_fixture_compare
        .weak knix_fixture_getenv
        main:
            pushq %rdi
            pushq %rsi
            subq $8, %rsp
            call k_init
            addq $8, %rsp
            popq %rsi
            popq %rdi
            jmp knix_fixture_main
        knix_fixture_errno:
            subq $8, %rsp
            call __errno_location@PLT
            movl (%rax), %eax
            addq $8, %rsp
            ret
        knix_fixture_errno_address:
            jmp __errno_location@PLT
        knix_fixture_copy_memory:
            jmp memcpy@PLT
        knix_fixture_compare:
            jmp strcmp@PLT
        knix_fixture_getenv:
            jmp getenv@PLT
        #else
        .globl _start, calloc, memset
        _start:
            andq $-16, %rsp
            xorl %edi, %edi
            xorl %esi, %esi
            call k_init
            call knix_fixture_main
            movl %eax, %edi
            jmp .Lexit
        calloc:
            cmpq $1, %rdi
            jne k_panic
            cmpq $256, %rsi
            ja k_panic
            cmpb $0, .Lallocated(%rip)
            jne k_panic
            movb $1, .Lallocated(%rip)
            leaq .Lallocation(%rip), %rax
            ret
        memset:
            movq %rdi, %rax
            testq %rdx, %rdx
            je 2f
        1:  movb %sil, (%rdi)
            incq %rdi
            decq %rdx
            jne 1b
        2:
            ret
        #endif
        START(KNIX_K_RUNTIME_VERSION):
            orq 8(%rsp), %r9
            jne k_panic
            ret
        k_panic:
            movl $127, %edi
        .Lexit:
            movl $60, %eax
            syscall
            ud2
        #elif defined(__aarch64__)
        #if defined(KNIX_FIXTURE_LIBC)
        .globl main, knix_fixture_errno, knix_fixture_errno_address, knix_fixture_copy_memory
        .globl knix_fixture_compare
        .weak knix_fixture_getenv
        main:
            stp x29, x30, [sp, #-32]!
            stp x0, x1, [sp, #16]
            bl k_init
            ldp x0, x1, [sp, #16]
            ldp x29, x30, [sp], #32
            b knix_fixture_main
        knix_fixture_errno:
            str x30, [sp, #-16]!
            bl __errno_location
            ldr w0, [x0]
            ldr x30, [sp], #16
            ret
        knix_fixture_errno_address:
            b __errno_location
        knix_fixture_copy_memory:
            b memcpy
        knix_fixture_compare:
            b strcmp
        knix_fixture_getenv:
            b getenv
        #else
        .globl _start, calloc, memset
        _start:
            mov w0, #0
            mov x1, #0
            bl k_init
            bl knix_fixture_main
            b .Lexit
        calloc:
            cmp x0, #1
            b.ne k_panic
            cmp x1, #256
            b.hi k_panic
            adrp x2, .Lallocated
            ldrb w3, [x2, :lo12:.Lallocated]
            cbnz w3, k_panic
            mov w3, #1
            strb w3, [x2, :lo12:.Lallocated]
            adrp x0, .Lallocation
            add x0, x0, :lo12:.Lallocation
            ret
        memset:
            mov x3, x0
            cbz x2, 2f
        1:  strb w1, [x3], #1
            subs x2, x2, #1
            b.ne 1b
        2:  ret
        #endif
        START(KNIX_K_RUNTIME_VERSION):
            orr x0, x5, x6
            cbnz x0, k_panic
            ret
        k_panic:
            mov w0, #127
        .Lexit:
            mov w8, #93
            svc #0
            brk #0
        #else
        #error Unsupported Linux fixture architecture
        #endif
        .section .note.GNU-stack,"",%progbits
        """);
}
