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
#elif defined(IMAGE_WRITE)
    movb $0, _start(%rip)
    jmp fail
#elif defined(STACK_EXECUTE)
    leaq -16(%rsp), %rax
    movq $0x050f00000063b8, %rcx
    movq %rcx, (%rax)
    jmp *%rax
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
