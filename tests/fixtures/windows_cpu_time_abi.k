import os;

fn main() {
    // Exercise user CPU accounting without trapping each instruction in the loop.
    write_stdout("""
        .text
        .globl knix_fixture_burn_cpu, knix_fixture_cpu_thread
        .type knix_fixture_burn_cpu, @function
        knix_fixture_burn_cpu:
            movl $768, %ecx
        1:  .rept 8192
            pause
            .endr
            decl %ecx
            jnz 1b
            ret
        .size knix_fixture_burn_cpu, .-knix_fixture_burn_cpu

        .type knix_fixture_cpu_thread, @function
        knix_fixture_cpu_thread:
            movq %rdx, %r9
            movq %rsi, %r10
            movq %rdi, %rsi
            movl $0x250f00, %edi
            xorl %edx, %edx
            xorl %r8d, %r8d
            movl $56, %eax
            syscall
            testq %rax, %rax
            jnz 2f
            call knix_fixture_burn_cpu
            movl $1, %edi
            movq %r9, %rsi
            movl $98, %eax
            syscall
            xorl %edi, %edi
            movl $60, %eax
            syscall
            ud2
        2:  ret
        .size knix_fixture_cpu_thread, .-knix_fixture_cpu_thread
        .section .note.GNU-stack,"",%progbits
        """);
}
