import os;

fn main() {
    write_stdout("""
        .text
        .globl _start
        _start:
            movq (%rsp), %r12
            subq $640, %rsp
            cmpq $3, %r12
            je .Lexception
            cmpq $2, %r12
            je .Lfault

            pcmpeqb %xmm8, %xmm8
            movss .Lone(%rip), %xmm8
            movups %xmm8, (%rsp)
            cmpq $0x3f800000, (%rsp)
            jne .Lfail
            cmpq $0, 8(%rsp)
            jne .Lfail

            cvtsi2sdq .Lnine(%rip), %xmm9
            mulsd .Ltwo(%rip), %xmm9
            divsd .Lthree(%rip), %xmm9
            comisd .Lsix(%rip), %xmm9
            jne .Lfail
            jp .Lfail
            movsd %xmm9, 16(%rsp)
            movq .Lsix(%rip), %rax
            cmpq %rax, 16(%rsp)
            jne .Lfail
            cvttsd2siq .Lfraction(%rip), %r14
            cmpq $3, %r14
            jne .Lfail

            bsrq .Lnine(%rip), %rax
            jz .Lfail
            cmpq $3, %rax
            jne .Lfail
            tzcntq .Lzero(%rip), %rcx
            jae .Lfail
            cmpq $64, %rcx
            jne .Lfail
            lzcntq .Lnine(%rip), %r8
            cmpq $60, %r8
            jne .Lfail

            pcmpeqb %xmm10, %xmm10
            paddq .Lincrements(%rip), %xmm10
            andpd .Lmask(%rip), %xmm10
            movups %xmm10, 32(%rsp)
            cmpq $0, 32(%rsp)
            jne .Lfail
            cmpq $2, 40(%rsp)
            jne .Lfail

            fxsave 64(%rsp)
            movl $0x5f80, 88(%rsp)
            fxrstor 64(%rsp)
            cvtsi2ssl .Lrounding(%rip), %xmm11
            movss %xmm11, 24(%rsp)
            cmpl $0x4b800001, 24(%rsp)
            jne .Lfail
            fxsave 64(%rsp)
            testb $0x20, 88(%rsp)
            jz .Lfail
            fldcw .Lx87(%rip)
            fnstcw 28(%rsp)
            cmpw $0x0b7f, 28(%rsp)
            jne .Lfail
            movl $42, %edi
            jmp .Lexit
        .Lfault:
            xorl %r15d, %r15d
            movss (%r15), %xmm0
            jmp .Lfail
        .Lexception:
            fxsave 64(%rsp)
            movl $0x1d80, 88(%rsp)
            fxrstor 64(%rsp)
            movsd .Ltwo(%rip), %xmm0
            divsd .Lzero(%rip), %xmm0
        .Lfail:
            movl $71, %edi
        .Lexit:
            movl $60, %eax
            syscall
            ud2

        .section .rodata
        .p2align 4
        .Lincrements: .quad 1, 3
        .Lmask: .quad -1, 2
        .Lzero: .quad 0
        .Ltwo: .quad 0x4000000000000000
        .Lthree: .quad 0x4008000000000000
        .Lfraction: .quad 0x400c000000000000
        .Lsix: .quad 0x4018000000000000
        .Lnine: .quad 9
        .Lone: .long 0x3f800000
        .Lrounding: .long 16777217
        .Lx87: .word 0x0b7f
        """);
}
