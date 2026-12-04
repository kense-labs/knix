import os;

fn main() {
    write_stdout("""
        .text
        .globl knix_fixture_readiness_handler, knix_fixture_readiness_restorer, knix_fixture_readiness_signal
        .globl knix_fixture_sleep_thread
        knix_fixture_sleep_thread:
            movq %rcx, %r9
            movq %rdx, %r8
            movq %rsi, %r10
            movq %rdi, %rsi
            xorl %edx, %edx
            movl $0x250f00, %edi
            movl $56, %eax
            syscall
            testq %rax, %rax
            jnz .Lparent
            movq %r8, %rdi
            xorl %esi, %esi
            movl $35, %eax
            syscall
            movq %rax, (%r9)
            xorl %edi, %edi
            movl $60, %eax
            syscall
            ud2
        .Lparent:
            ret

        knix_fixture_readiness_handler:
            leaq .Lhandler(%rip), %rax
            ret
        knix_fixture_readiness_restorer:
            leaq .Lrestore(%rip), %rax
            ret
        knix_fixture_readiness_signal:
            movq .Lcount(%rip), %rax
            movq %rax, (%rdi)
            movq .Lmask(%rip), %rax
            movq %rax, 8(%rdi)
            ret
        .Lhandler:
            addq $1, .Lcount(%rip)
            movq 296(%rdx), %rax
            movq %rax, .Lmask(%rip)
            ret
        .Lrestore:
            movl $15, %eax
            syscall
            ud2
        .bss
        .balign 8
        .Lcount:
            .zero 8
        .Lmask:
            .zero 8
        .section .note.GNU-stack,"",%progbits
        """);
}
