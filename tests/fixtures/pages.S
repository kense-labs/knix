.section .text
.global _start
_start:
    movl $9, %eax
    xorl %edi, %edi
    movl $8192, %esi
    movl $3, %edx
    movl $0x22, %r10d
    movq $-1, %r8
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    js fail
    movq %rax, %r12
    cmpw $0, (%r12)
    jne fail
    movw $0x6b6f, (%r12)

    movl $10, %eax
    leaq 4096(%r12), %rdi
    movl $4096, %esi
    xorl %edx, %edx
    syscall
    testq %rax, %rax
    jnz fail

    movl $1, %eax
    movl $1, %edi
    movq %r12, %rsi
    movl $2, %edx
    syscall
    cmpq $2, %rax
    jne fail

    movl $11, %eax
    movq %r12, %rdi
    movl $8192, %esi
    syscall
    testq %rax, %rax
    jnz fail

    movl $1, %eax
    movl $1, %edi
    movq %r12, %rsi
    movl $2, %edx
    syscall
    cmpq $-14, %rax
    jne fail

    xorl %edi, %edi
    jmp done
fail:
    movl $99, %edi
done:
    movl $60, %eax
    syscall
    ud2
.section .note.GNU-stack,"",@progbits
