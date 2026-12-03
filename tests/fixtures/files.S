.section .text
.global _start
_start:
    cmpq $2, (%rsp)
    jne fail
    movq 16(%rsp), %rsi
    movl $257, %eax
    movl $-100, %edi
    xorl %edx, %edx
    xorl %r10d, %r10d
    syscall
    testq %rax, %rax
    js fail
    movl %eax, %r12d

    xorl %eax, %eax
    movl %r12d, %edi
    leaq bytes(%rip), %rsi
    movl $2, %edx
    syscall
    cmpq $2, %rax
    jne fail
    cmpw $0x6261, bytes(%rip)
    jne fail

    movl $17, %eax
    movl %r12d, %edi
    leaq bytes(%rip), %rsi
    movl $2, %edx
    movl $4, %r10d
    syscall
    cmpq $2, %rax
    jne fail
    cmpw $0x6665, bytes(%rip)
    jne fail

    movl $32, %eax
    movl %r12d, %edi
    syscall
    testq %rax, %rax
    js fail
    movl %eax, %r13d

    movl $8, %eax
    movl %r12d, %edi
    movl $1, %esi
    movl $1, %edx
    syscall
    cmpq $3, %rax
    jne fail

    xorl %eax, %eax
    movl %r13d, %edi
    leaq bytes(%rip), %rsi
    movl $2, %edx
    syscall
    cmpq $2, %rax
    jne fail
    cmpw $0x6564, bytes(%rip)
    jne fail

    movl $5, %eax
    movl %r12d, %edi
    leaq info(%rip), %rsi
    syscall
    testq %rax, %rax
    jnz fail
    cmpq $6, info+48(%rip)
    jne fail
    movl info+24(%rip), %ecx
    andl $0xf000, %ecx
    cmpl $0x8000, %ecx
    jne fail

    movl $262, %eax
    movl %r12d, %edi
    leaq empty(%rip), %rsi
    leaq info(%rip), %rdx
    movl $0x1000, %r10d
    syscall
    testq %rax, %rax
    jnz fail
    cmpq $6, info+48(%rip)
    jne fail

    movl $3, %eax
    movl %r12d, %edi
    syscall
    testq %rax, %rax
    jnz fail

    xorl %eax, %eax
    movl %r13d, %edi
    leaq bytes(%rip), %rsi
    movl $2, %edx
    syscall
    cmpq $1, %rax
    jne fail
    cmpb $'f', bytes(%rip)
    jne fail

    movl $8, %eax
    movl %r13d, %edi
    movq $-2, %rsi
    movl $2, %edx
    syscall
    cmpq $4, %rax
    jne fail

    movl $3, %eax
    movl %r13d, %edi
    syscall
    testq %rax, %rax
    jnz fail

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
    .ascii "file contracts passed\n"
.set message_size, . - message
empty:
    .byte 0

.section .bss
.lcomm bytes, 8
.lcomm info, 144
.section .note.GNU-stack,"",@progbits
