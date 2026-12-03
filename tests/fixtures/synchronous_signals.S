#if defined(REPAIR_PAGE) || defined(UNMAPPED_PAGE)
#define FAULT_SIGNAL 11
#define TRAP_VECTOR 14
#if defined(REPAIR_PAGE)
#define SIGNAL_CODE 2
#else
#define SIGNAL_CODE 1
#endif
#elif defined(FILE_HOLE)
#define FAULT_SIGNAL 7
#define TRAP_VECTOR 14
#define SIGNAL_CODE 2
#elif defined(DIVIDE)
#define FAULT_SIGNAL 8
#define TRAP_VECTOR 0
#define SIGNAL_CODE 1
#elif defined(PROTECTION)
#define FAULT_SIGNAL 11
#define TRAP_VECTOR 13
#define SIGNAL_CODE 128
#else
#define FAULT_SIGNAL 4
#define TRAP_VECTOR 6
#define SIGNAL_CODE 2
#endif

.section .text
.global _start
_start:
#if defined(FILE_HOLE)
    cmpq $2, (%rsp)
    jne fail
    movq 16(%rsp), %rsi
    movl $257, %eax
    movl $-100, %edi
    xorl %edx, %edx
    syscall
    testq %rax, %rax
    js fail
    movq %rax, %r8
    movl $8192, %esi
    movl $1, %edx
    movl $2, %r10d
#elif defined(REPAIR_PAGE)
    movq $-1, %r8
    movl $4096, %esi
    xorl %edx, %edx
    movl $0x22, %r10d
#endif
#if defined(FILE_HOLE) || defined(REPAIR_PAGE)
    movl $9, %eax
    xorl %edi, %edi
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    js fail
    movq %rax, %r13
#if defined(FILE_HOLE)
    addq $4096, %r13
#endif
#elif defined(UNMAPPED_PAGE) || defined(PROTECTION)
    xorl %r13d, %r13d
#else
    leaq fault_instruction(%rip), %r13
#endif

    movl $13, %eax
    movl $FAULT_SIGNAL, %edi
    leaq action(%rip), %rsi
    xorl %edx, %edx
    movl $8, %r10d
    syscall
    testq %rax, %rax
    jnz fail
#if defined(MISSING_STACK)
    movl $131, %eax
    leaq alternate(%rip), %rdi
    xorl %esi, %esi
    syscall
    testq %rax, %rax
    jnz fail
    movq %rsp, %r14
    xorl %esp, %esp
#endif
#if defined(BLOCKED_FAULT)
    movl $14, %eax
    xorl %edi, %edi
    leaq blocked(%rip), %rsi
    xorl %edx, %edx
    movl $8, %r10d
    syscall
    testq %rax, %rax
    jnz fail
#endif
    movl $0x11223344, %r12d
    movl $0x55667788, %eax
    movd %eax, %xmm0
    fld1
#if defined(DIVIDE)
    movl $1, %eax
    xorl %edx, %edx
    xorl %ecx, %ecx
#endif
fault_instruction:
#if TRAP_VECTOR == 14
    movq (%r13), %rax
#elif defined(DIVIDE)
    divl %ecx
#elif defined(PROTECTION)
    cli
#else
    ud2
#endif
resume_address:
#if defined(REPAIR_PAGE)
    testq %rax, %rax
    jnz fail
    movb $42, (%r13)
    cmpb $42, (%r13)
    jne fail
#elif defined(DIVIDE)
    cmpq $1, %rax
    jne fail
#endif
    cmpl $1, seen(%rip)
    jne fail
    cmpl $0x11223344, %r12d
    jne fail
    movd %xmm0, %eax
    cmpl $0x55667788, %eax
    jne fail
    fistpl result(%rip)
    cmpl $1, result(%rip)
    jne fail
    movl $42, %edi
    jmp done

handler:
    cmpl $FAULT_SIGNAL, %edi
    jne fail
    cmpl $FAULT_SIGNAL, (%rsi)
    jne fail
    cmpl $SIGNAL_CODE, 8(%rsi)
    jne fail
    cmpq %r13, 16(%rsi)
    jne fail
    cmpq $TRAP_VECTOR, 200(%rdx)
    jne fail
#if TRAP_VECTOR == 14
    cmpq %r13, 216(%rdx)
    jne fail
    movq 192(%rdx), %rax
    andl $6, %eax
    cmpl $4, %eax
    jne fail
#endif
    leaq fault_instruction(%rip), %rax
    cmpq %rax, 168(%rdx)
    jne fail
#if defined(MISSING_STACK)
    cmpq $0, 160(%rdx)
    jne fail
    leaq signal_stack(%rip), %rax
    cmpq %rax, %rsp
    jb fail
    addq $32768, %rax
    cmpq %rax, %rsp
    jae fail
    movq %r14, 160(%rdx)
#endif
#if defined(REPAIR_PAGE)
    movl $10, %eax
    movq %r13, %rdi
    movl $4096, %esi
    movl $3, %edx
    syscall
    testq %rax, %rax
    jnz fail
#else
    leaq resume_address(%rip), %rax
    movq %rax, 168(%rdx)
#endif
    incl seen(%rip)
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

.section .data
.balign 8
action:
#if defined(IGNORED_FAULT)
    .quad 1, 0, 0, 0
#elif defined(MISSING_STACK)
    .quad handler, 0x0c000004, restorer, 0
alternate:
    .quad signal_stack, 0, 32768
#else
    .quad handler, 0x04000004, restorer, 0
#endif
blocked:
    .quad 1 << (FAULT_SIGNAL - 1)
.section .bss
.lcomm seen, 4
.lcomm result, 4
#if defined(MISSING_STACK)
.lcomm signal_stack, 32768
#endif
.section .note.GNU-stack,"",@progbits
