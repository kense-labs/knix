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

            movl $202, %eax
            leaq .Lfutex(%rip), %rdi
            movl $129, %esi
            movl $1, %edx
            syscall
            cmpq $1, %rax
            jne .Lbad
            cmpl $2, .Lprogress(%rip)
            jne .Lbad

            movl $202, %eax
            leaq .Lfutex(%rip), %rdi
            movl $128, %esi
            xorl %edx, %edx
            leaq .Ltimeout(%rip), %r10
            syscall
            cmpq $-110, %rax
            jne .Lbad
            movl $42, %edi
            jmp .Lexit

        .Lchild:
            call .Lwait
            testq %rax, %rax
            jne .Lbad
            movl $2, .Lprogress(%rip)
        .Lspin:
            jmp .Lspin

        .Lwait:
            movl $202, %eax
            leaq .Lfutex(%rip), %rdi
            movl $128, %esi
            xorl %edx, %edx
            xorl %r10d, %r10d
            syscall
            ret

        .Lbad:
            movl $95, %edi
        .Lexit:
            movl $231, %eax
            syscall
            ud2
        .size _start, .-_start

        .section .rodata
        .balign 8
        .Ltimeout: .quad 0, 2000000
        .data
        .balign 4
        .Lfutex: .long 0
        .Lprogress: .long 0
        .section .note.GNU-stack,"",%progbits
        """);
}
