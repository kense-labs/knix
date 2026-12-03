.section .text
.global _start
_start:
#if defined(TERMINATE_SIGNAL)
    movl $39, %eax
    syscall
    movl %eax, %edi
    movl $15, %esi
    movl $62, %eax
    syscall
    jmp fail
#endif
    movl $131, %eax
    leaq alternate(%rip), %rdi
    xorl %esi, %esi
    syscall
    testq %rax, %rax
    jnz fail

    movl $13, %eax
    movl $10, %edi
    leaq action(%rip), %rsi
    leaq previous_action(%rip), %rdx
    movl $8, %r10d
    syscall
    testq %rax, %rax
    jnz fail
    cmpq $0, previous_action(%rip)
    jne fail

    movl $14, %eax
    xorl %edi, %edi
    leaq blocked(%rip), %rsi
    leaq previous_mask(%rip), %rdx
    movl $8, %r10d
    syscall
    testq %rax, %rax
    jnz fail
    cmpq $0, previous_mask(%rip)
    jne fail

    movl $39, %eax
    syscall
    movl %eax, expected_pid(%rip)
    movl %eax, %edi
    movl $10, %esi
    movl $62, %eax
    syscall
    testq %rax, %rax
    jnz fail
    cmpl $0, observed(%rip)
    jne fail
    movl expected_pid(%rip), %edi
    movl $10, %esi
    movl $62, %eax
    syscall
    testq %rax, %rax
    jnz fail

    movl $127, %eax
    leaq previous_mask(%rip), %rdi
    movl $8, %esi
    syscall
    testq %rax, %rax
    jnz fail
    testq $0x200, previous_mask(%rip)
    jz fail

    movl $14, %eax
    movl $1, %edi
    leaq blocked(%rip), %rsi
    xorl %edx, %edx
    movl $8, %r10d
    movl $0x11223344, %r12d
    movl $0x55667788, %r13d
    movd %r13d, %xmm0
    fld1
    syscall
    testq %rax, %rax
    jnz fail
    cmpl $0x11223344, %r12d
    jne fail
    movd %xmm0, %r13d
    cmpl $0x55667788, %r13d
    jne fail
    fistpl float_result(%rip)
    cmpl $1, float_result(%rip)
    jne fail
#if defined(NESTED_DELIVERY)
    cmpl $2, observed(%rip)
#else
    cmpl $1, observed(%rip)
#endif
    jne fail

    movl $13, %eax
    movl $12, %edi
    leaq ignore_action(%rip), %rsi
    xorl %edx, %edx
    movl $8, %r10d
    syscall
    testq %rax, %rax
    jnz fail
    movl $62, %eax
    movl expected_pid(%rip), %edi
    movl $12, %esi
    syscall
    testq %rax, %rax
    jnz fail

    movl $62, %eax
    movl $0x7fffffff, %edi
    xorl %esi, %esi
    syscall
    cmpq $-3, %rax
    jne fail

    movl $1, %eax
    movl $1, %edi
    leaq message(%rip), %rsi
    movl $message_size, %edx
    syscall
    cmpq $message_size, %rax
    jne fail
    movl $42, %edi
    jmp done

handler:
    cmpl $10, %edi
    jne fail
    movl expected_pid(%rip), %eax
    cmpl %eax, 16(%rsi)
    jne fail
    testq %rdx, %rdx
    jz fail
    cmpl $0x11223344, 72(%rdx)
    jne fail
    leaq signal_stack(%rip), %rax
    cmpq %rax, %rsp
    jb fail
    leaq 65536(%rax), %rax
    cmpq %rax, %rsp
    jae fail
    incl observed(%rip)
#if defined(NESTED_DELIVERY)
    cmpl $1, observed(%rip)
    jne nested_done
    movl expected_pid(%rip), %edi
    movl $10, %esi
    movl $62, %eax
    syscall
    testq %rax, %rax
    jnz fail
nested_done:
#elif defined(BAD_SIGNAL_RIP)
    movq $-4096, 168(%rdx)
#elif defined(BAD_SIGNAL_MXCSR)
    movq 224(%rdx), %rax
    orl $0x80000000, 24(%rax)
#endif
    xorl %r12d, %r12d
    pxor %xmm0, %xmm0
    fninit
    fldz
    ret

restorer:
    movl $15, %eax
    syscall
    ud2

fail:
    movl $99, %edi
done:
    movl $60, %eax
    syscall
    ud2

.section .rodata
message:
    .ascii "guest signal delivery passed\n"
.set message_size, . - message

.section .data
.balign 8
alternate:
    .quad signal_stack, 0, 65536
action:
#if defined(NESTED_DELIVERY)
    .quad handler, 0x4c000004, restorer, 0
#else
    .quad handler, 0x0c000004, restorer, 0
#endif
ignore_action:
    .quad 1, 0, 0, 0
blocked:
    .quad 0x200

.section .bss
.lcomm previous_action, 32
.lcomm previous_mask, 8
.lcomm expected_pid, 4
.lcomm observed, 4
.lcomm float_result, 4
.lcomm signal_stack, 65536
.section .note.GNU-stack,"",@progbits
