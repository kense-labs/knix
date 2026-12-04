import os;

fn main() {
    write_stdout("""
        .text
        .globl knix_fixture_readiness_handler, knix_fixture_readiness_restorer, knix_fixture_readiness_signal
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
