import os;

fn main() {
    // The kernel returns the child on a different stack and installs its TLS.
    // Publish the observed register state before exiting only the child thread.
    write_stdout("""
        .text
        .globl knix_fixture_clone, knix_fixture_load, knix_fixture_store
        .type knix_fixture_clone, %function
        knix_fixture_clone:
        #if defined(__x86_64__)
            movl $435, %eax
            syscall
            testq %rax, %rax
            jne 1f
            movq %rsp, 16(%rdx)
            movq %fs:0, %r8
            movq %r8, 24(%rdx)
            movl $186, %eax
            syscall
            cmpl %eax, 4(%rdx)
            je 2f
            movl $-1, %eax
        2:  movl %eax, 8(%rdx)
            xorl %edi, %edi
            movl $60, %eax
            syscall
            ud2
        #elif defined(__aarch64__)
            mov w8, #435
            svc #0
            cbnz x0, 1f
            mov x3, sp
            mrs x4, tpidr_el0
            ldr x4, [x4]
            stp x3, x4, [x2, #16]
            mov w8, #178
            svc #0
            ldr w3, [x2, #4]
            cmp w0, w3
            csinv w0, w0, wzr, eq
            add x3, x2, #8
            stlr w0, [x3]
            mov w0, #0
            mov w8, #93
            svc #0
            brk #0
        #endif
        1:  ret
        .size knix_fixture_clone, .-knix_fixture_clone

        .type knix_fixture_load, %function
        knix_fixture_load:
        #if defined(__x86_64__)
            movl (%rdi), %eax
        #elif defined(__aarch64__)
            ldar w0, [x0]
        #endif
            ret
        .size knix_fixture_load, .-knix_fixture_load

        .type knix_fixture_store, %function
        knix_fixture_store:
        #if defined(__x86_64__)
            movl %esi, (%rdi)
        #elif defined(__aarch64__)
            stlr w1, [x0]
        #endif
            ret
        .size knix_fixture_store, .-knix_fixture_store
        .section .note.GNU-stack,"",%progbits
        """);
}
