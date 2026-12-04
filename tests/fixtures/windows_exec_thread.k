import os;

fn main() {
    write_stdout("""
        .text
        .globl _start
        .type _start, %function
        _start:
            movl $9, %eax
            xorl %edi, %edi
            movl $4096, %esi
            movl $3, %edx
            movl $0x22, %r10d
            movq $-1, %r8
            xorl %r9d, %r9d
            syscall
            testq %rax, %rax
            js .Lbad
            leaq 4096(%rax), %rsi
            movl $0x50f00, %edi
            xorl %edx, %edx
            xorl %r10d, %r10d
            xorl %r8d, %r8d
            movl $56, %eax
            syscall
            testq %rax, %rax
            js .Lbad
            jz .Lchild
        .Lparent:
            jmp .Lparent

        .Lchild:
            movl $59, %eax
            leaq .Lpath(%rip), %rdi
            leaq .Largv(%rip), %rsi
            xorl %edx, %edx
            syscall
        .Lbad:
            movl $98, %edi
            movl $231, %eax
            syscall
            ud2
        .size _start, .-_start

        .section .rodata
        .Lpath: .asciz "/target"
        .Lchain: .asciz "chain"
        .balign 8
        .Largv: .quad .Lpath, .Lchain, 0
        .section .note.GNU-stack,"",%progbits
        """);
}
