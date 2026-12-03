.section .text
.global _start
_start:
    cmpq $2, (%rsp)
    jne fail
    movq 16(%rsp), %rsi
    movl $257, %eax
    movl $-100, %edi
    xorl %edx, %edx
    syscall
    testq %rax, %rax
    js fail
    movl %eax, %r13d

    movl $9, %eax
    xorl %edi, %edi
#if defined(READ_BEYOND_EOF) || defined(WRITE_BEYOND_EOF)
    movl $8192, %esi
#else
    movl $4096, %esi
#endif
#if defined(WRITE_BEYOND_EOF)
    movl $1, %edx
#else
    movl $3, %edx
#endif
    movl $2, %r10d
    movl %r13d, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    js fail
    movq %rax, %r12
    cmpw $0x6261, (%r12)
    jne fail
#if defined(READ_BEYOND_EOF)
    movb 4096(%r12), %al
    jmp fail
#elif defined(WRITE_BEYOND_EOF)
    movb $1, 4096(%r12)
    jmp fail
#endif
    movb $'z', (%r12)

    movl $17, %eax
    movl %r13d, %edi
    leaq scratch(%rip), %rsi
    movl $2, %edx
    xorl %r10d, %r10d
    syscall
    cmpq $2, %rax
    jne fail
    cmpw $0x6261, scratch(%rip)
    jne fail

    movl $3, %eax
    movl %r13d, %edi
    syscall
    testq %rax, %rax
    jnz fail
    cmpw $0x627a, (%r12)
    jne fail

    movl $9, %eax
    movq %r12, %rdi
    movl $4096, %esi
    movl $3, %edx
    movl $0x32, %r10d
    movq $-1, %r8
    xorl %r9d, %r9d
    syscall
    cmpq %r12, %rax
    jne fail
    cmpq $0, (%r12)
    jne fail

    movl $1, %eax
    movl $1, %edi
    leaq message(%rip), %rsi
    movl $message_size, %edx
    syscall
    cmpq $message_size, %rax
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
message:
    .ascii "private file mapping passed\n"
.set message_size, . - message
.section .bss
.lcomm scratch, 8
.section .note.GNU-stack,"",@progbits
