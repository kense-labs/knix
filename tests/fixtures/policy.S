.section .text
.global _start
_start:
    movl $257, %eax
    movl $-100, %edi
    leaq unavailable(%rip), %rsi
    xorl %edx, %edx
    syscall
    cmpq $-2, %rax
    jne fail

    movl $257, %eax
    movl $-100, %edi
    leaq granted(%rip), %rsi
    movl $1, %edx
    syscall
    cmpq $-30, %rax
    jne fail

    movl $41, %eax
    movl $2, %edi
    movl $1, %esi
    xorl %edx, %edx
    syscall
    cmpq $-97, %rax
    jne fail

    xorl %edi, %edi
    jmp done
fail:
    movl $99, %edi
done:
    movl $60, %eax
    syscall
    ud2

.section .rodata
unavailable:
    .asciz "/etc/passwd"
granted:
    .asciz "/input"
.section .note.GNU-stack,"",@progbits
