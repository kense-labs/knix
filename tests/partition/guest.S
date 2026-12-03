.section .text
.global _start
_start:
    testq $15, %rsp
    jne fail
    cmpq $2, (%rsp)
    jne fail
    movq 16(%rsp), %rax
    cmpw $120, (%rax)
    jne fail
    cmpq $0, zeroed(%rip)
    jne fail
    movq $42, zeroed(%rip)
    cmpq $42, zeroed(%rip)
    jne fail

#if defined(DIRECT_PORT)
    movb $99, %al
    outb %al, $0xf4
    jmp fail
#elif defined(SUPERVISOR_READ)
    movabsq $0xffff800000000000, %rax
    movb (%rax), %al
    jmp fail
#elif defined(UNMAPPED)
    xorl %eax, %eax
    movb (%rax), %al
    jmp fail
#elif defined(IMAGE_WRITE)
    movb $0, _start(%rip)
    jmp fail
#elif defined(STACK_EXECUTE)
    leaq -16(%rsp), %rax
    movq $0x050f00000063b8, %rcx
    movq %rcx, (%rax)
    jmp *%rax
#elif defined(ARENA_REVOKE) || defined(ARENA_REPLY)
    movabsq $0x500000000000, %r12
#if defined(ARENA_REVOKE)
    movb $42, (%r12)
#else
    movb $0xc3, (%r12)
#endif
    movl $10, %eax
    syscall
    cmpq $1234, %rax
    jne fail
#if defined(ARENA_REVOKE)
    cmpb $42, (%r12)
    jne fail
    movb $17, (%r12)
#else
    call *%r12
#endif
    movl $60, %eax
    syscall
    ud2
#else
    movl $60, %eax
    movl $42, %edi
    syscall
    ud2
#endif
fail:
    movl $99, %eax
    syscall
    ud2

.section .bss
.balign 8
zeroed:
    .zero 8
.section .note.GNU-stack,"",@progbits
