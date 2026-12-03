.section .text
.global _start
_start:
    xorl %r12d, %r12d
again:
    movl $1, %eax
    movl $1, %edi
    leaq bytes(%rip), %rsi
    movl $65536, %edx
    syscall
    cmpq $-27, %rax
    je capped
    testq %rax, %rax
    jle fail
    addq %rax, %r12
    cmpq $4194304, %r12
    ja fail
    jmp again
capped:
    cmpq $4194304, %r12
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
.lcomm bytes, 65536
.section .note.GNU-stack,"",@progbits
