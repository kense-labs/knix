import os;

fn main() {
    write_stdout("""
        .text
        .globl _start
        .type _start, @function
        _start:
            movq (%rsp), %rcx
            cmpq $2, %rcx
            je .Lzero
            cmpq $3, %rcx
            je .Loverflow
            cmpq $4, %rcx
            je .Linaccessible

            movabsq $0x1020304050600124, %rax
            divb .Lthree(%rip)
            movabsq $0x1020304050600161, %rcx
            cmpq %rcx, %rax
            jne .Lbad

            movabsq $0x112233445566ff85, %rax
            movabsq $0x223344556677ffff, %rdx
            idivw .Lten(%rip)
            movabsq $0x112233445566fff4, %rcx
            cmpq %rcx, %rax
            jne .Lbad
            movabsq $0x223344556677fffd, %rcx
            cmpq %rcx, %rdx
            jne .Lbad

            movabsq $0x11223344ffffff85, %rax
            movabsq $0x22334455ffffffff, %rdx
            idivl .Lten(%rip)
            movl $0xfffffff4, %ecx
            cmpq %rcx, %rax
            jne .Lbad
            movl $0xfffffffd, %ecx
            cmpq %rcx, %rdx
            jne .Lbad

            movl $1, %edx
            movl $3, %eax
            divq .Lthree(%rip)
            movabsq $0x5555555555555556, %rcx
            cmpq %rcx, %rax
            jne .Lbad
            cmpq $1, %rdx
            jne .Lbad
            movl $42, %edi
            jmp .Lexit

        .Lzero:
            xorl %eax, %eax
            divb .Lzero_data(%rip)
            jmp .Lbad
        .Loverflow:
            movl $0x80000000, %eax
            cltd
            idivl .Lminus_one(%rip)
            jmp .Lbad
        .Linaccessible:
            xorl %ecx, %ecx
            divq (%rcx)
        .Lbad:
            movl $93, %edi
        .Lexit:
            movl $60, %eax
            syscall
            ud2
        .size _start, .-_start

        .section .rodata
        .balign 8
        .Lthree: .quad 3
        .Lten: .quad 10
        .Lminus_one: .long -1
        .Lzero_data: .byte 0
        .section .note.GNU-stack,"",%progbits
        """);
}
