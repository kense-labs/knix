.section .text
.global _start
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
    js fail
    movq %rax, %r12
    movb $42, (%r12)

    movl $10, %eax
    movq %r12, %rdi
    movl $4096, %esi
    movl $1, %edx
    syscall
    testq %rax, %rax
    jnz fail
    movb $7, (%r12)

fail:
    movl $60, %eax
    movl $99, %edi
    syscall
    ud2
.section .note.GNU-stack,"",@progbits
