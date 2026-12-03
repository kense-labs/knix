.section .text
.global _start
_start:
    movq (%rsp), %rcx
    leaq 16(%rsp,%rcx,8), %rsi
skip_env:
    lodsq
    testq %rax, %rax
    jne skip_env
    xorl %r12d, %r12d
    xorl %r14d, %r14d
aux:
    lodsq
    movq %rax, %rcx
    lodsq
    cmpq $9, %rcx
    jne maybe_base
    movq %rax, %r12
maybe_base:
    cmpq $7, %rcx
    jne next
    movq %rax, %r14
next:
    testq %rcx, %rcx
    jne aux
    testq %r12, %r12
    jz fail
    testq %r14, %r14
    jz fail
    movl $0x4b4e4958, %r13d
    jmp *%r12
fail:
    movl $99, %edi
    movl $60, %eax
    syscall
    ud2
.section .note.GNU-stack,"",@progbits
