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

#if defined(REVOKE_ACROSS_THREADS)
    movl $56, %eax
    movl $0x50f00, %edi
    leaq thread_stack+65536(%rip), %rsi
    syscall
    testq %rax, %rax
    js fail
    jz worker
wait_ready:
    pause
    cmpl $0, ready(%rip)
    je wait_ready
#endif
    movl $10, %eax
    movq %r12, %rdi
    movl $4096, %esi
    movl $1, %edx
    syscall
    testq %rax, %rax
    jnz fail
#if defined(REVOKE_ACROSS_THREADS)
    movl $1, revoked(%rip)
wait_for_worker_fault:
    pause
    jmp wait_for_worker_fault
worker:
    movb $43, (%r12)
    movl $1, ready(%rip)
wait_revoked:
    pause
    cmpl $0, revoked(%rip)
    je wait_revoked
#endif
    movb $7, (%r12)

fail:
    movl $231, %eax
    movl $99, %edi
    syscall
    ud2
#if defined(REVOKE_ACROSS_THREADS)
.section .bss
.lcomm ready, 4
.lcomm revoked, 4
.lcomm thread_stack, 65536
#endif
.section .note.GNU-stack,"",@progbits
