import os;

fn main() {
    write_stdout("""
        .text
        .globl knix_fixture_stack_first, knix_fixture_stack_second, knix_fixture_stack_overflow
        .globl knix_fixture_stack_restorer, knix_fixture_stack_clone
        knix_fixture_stack_first:
            movq %rdi, .Lpid(%rip)
            movq %rsi, .Lobserved(%rip)
            leaq .Lfirst(%rip), %rax
            ret
        knix_fixture_stack_second:
            leaq .Lsecond(%rip), %rax
            ret
        knix_fixture_stack_overflow:
            movq %rdi, .Lpid(%rip)
            movq %rsi, .Lnear_base(%rip)
            leaq .Loverflow(%rip), %rax
            ret
        knix_fixture_stack_restorer:
            leaq .Lrestore(%rip), %rax
            ret
        knix_fixture_stack_clone:
            movq %rdx, %r9
            movq %rsi, %r10
            movq %rdi, %rsi
            xorl %edx, %edx
            xorl %r8d, %r8d
            movl $0x250f00, %edi
            movl $56, %eax
            syscall
            testq %rax, %rax
            jne .Lparent
            subq $32, %rsp
            xorl %edi, %edi
            movq %rsp, %rsi
            movl $131, %eax
            syscall
            movq %rax, 0(%r9)
            movq 0(%rsp), %rax
            movq %rax, 8(%r9)
            movl 8(%rsp), %eax
            movq %rax, 16(%r9)
            movq 16(%rsp), %rax
            movq %rax, 24(%r9)
            xorl %edi, %edi
            movl $60, %eax
            syscall
            ud2
        .Lparent:
            ret
        .Lfirst:
            movq .Lobserved(%rip), %r9
            movq %rsp, 0(%r9)
            movl 24(%rdx), %eax
            movq %rax, 40(%r9)
            movq 16(%rdx), %rax
            movq %rax, 56(%r9)
            subq $32, %rsp
            xorl %edi, %edi
            movq %rsp, %rsi
            movl $131, %eax
            syscall
            movl 8(%rsp), %eax
            movq %rax, 16(%r9)
            leaq .Ldisable(%rip), %rdi
            xorl %esi, %esi
            movl $131, %eax
            syscall
            movq %rax, 32(%r9)
            movq .Lpid(%rip), %rdi
            movl $12, %esi
            movl $62, %eax
            syscall
            addq $32, %rsp
            ret
        .Lsecond:
            movq .Lobserved(%rip), %r9
            testq %r9, %r9
            je .Lempty
            movq %rsp, 8(%r9)
            movl 24(%rdx), %eax
            movq %rax, 48(%r9)
            subq $32, %rsp
            xorl %edi, %edi
            movq %rsp, %rsi
            movl $131, %eax
            syscall
            movl 8(%rsp), %eax
            movq %rax, 24(%r9)
            addq $32, %rsp
        .Lempty:
            ret
        .Loverflow:
            movq .Lnear_base(%rip), %rsp
            movq .Lpid(%rip), %rdi
            movl $12, %esi
            movl $62, %eax
            syscall
            ud2
        .Lrestore:
            movl $15, %eax
            syscall
            ud2
        .section .rodata
        .balign 8
        .Ldisable: .quad 0, 2, 0
        .bss
        .balign 8
        .Lpid: .zero 8
        .Lobserved: .zero 8
        .Lnear_base: .zero 8
        .section .note.GNU-stack,"",%progbits
        """);
}
