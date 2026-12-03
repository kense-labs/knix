.section .text
.global _start
_start:
    cmpq $2, (%rsp)
    jne fail
    movq 16(%rsp), %rsi
    movl $257, %eax
    movl $-100, %edi
    xorl %edx, %edx
    syscall
    testq %rax, %rax
    js fail
    movl %eax, %r12d

    xorl %eax, %eax
    movl %r12d, %edi
    leaq bytes+4094(%rip), %rsi
    movl $4, %edx
    syscall
    cmpq $2, %rax
    jne fail
    cmpw $0x6261, bytes+4094(%rip)
    jne fail

    movl $8, %eax
    movl %r12d, %edi
    xorl %esi, %esi
    movl $1, %edx
    syscall
    cmpq $2, %rax
    jne fail

    movl $1, %eax
    movl $1, %edi
    leaq bytes+4094(%rip), %rsi
    movl $2, %edx
    syscall
    cmpq $2, %rax
    jne fail

    xorl %edi, %edi
    jmp done
fail:
    movl $99, %edi
done:
    movl $60, %eax
    syscall
    ud2

.section .bss
.balign 4096
bytes:
    .zero 4096
.section .note.GNU-stack,"",@progbits
