.section .text
.global _start
_start:
    movq (%rsp), %r12
    cmpq $1, %r12
    je install
    orl $0x10000000, action+8(%rip)

install:
    movl $13, %eax
    movl $10, %edi
    leaq action(%rip), %rsi
    xorl %edx, %edx
    movl $8, %r10d
    syscall
    testq %rax, %rax
    jnz fail
    movl $39, %eax
    syscall
    movl %eax, %r14d
    movl $186, %eax
    syscall
    movl %eax, %r13d

    movl $56, %eax
    movl $0x50f00, %edi
    leaq child_stack+65536(%rip), %rsi
    xorl %edx, %edx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    syscall
    testq %rax, %rax
    js fail
    jz worker

    movl $202, %eax
    leaq word(%rip), %rdi
    movl $128, %esi
    xorl %edx, %edx
    xorl %r10d, %r10d
    syscall
    cmpq $1, %r12
    jne restarted
    cmpq $-4, %rax
    jne fail
    jmp observe
restarted:
    testq %rax, %rax
    jnz fail
observe:
    cmpl $0, handled(%rip)
    je fail
    movl $1, %eax
    movl $1, %edi
    leaq message(%rip), %rsi
    movl $message_size, %edx
    syscall
    cmpq $message_size, %rax
    jne fail
    movl $42, %edi
    jmp done

worker:
    movl $202, %eax
    leaq delay_word(%rip), %rdi
    movl $128, %esi
    xorl %edx, %edx
    leaq delay(%rip), %r10
    syscall
    cmpq $-110, %rax
    jne fail
    movl $234, %eax
    movl %r14d, %edi
    movl %r13d, %esi
    movl $10, %edx
    syscall
    testq %rax, %rax
    jnz fail
    cmpq $1, %r12
    je worker
    cmpl $0, handled(%rip)
    je worker
wake:
    movl $202, %eax
    leaq word(%rip), %rdi
    movl $129, %esi
    movl $1, %edx
    syscall
    testq %rax, %rax
    je wake
    cmpq $1, %rax
    jne fail
    xorl %edi, %edi
    movl $60, %eax
    syscall
    ud2

handler:
    incl handled(%rip)
    ret

restorer:
    movl $15, %eax
    syscall
    ud2

fail:
    movl $99, %edi
done:
    movl $231, %eax
    syscall
    ud2

.section .rodata
.balign 8
delay:
    .quad 0, 3000000
message:
    .ascii "guest futex signal passed\n"
.set message_size, . - message
.section .data
.balign 8
action:
    .quad handler, 0x04000000, restorer, 0
.section .bss
.balign 8
word:
    .zero 4
delay_word:
    .zero 4
handled:
    .zero 4
.lcomm child_stack, 65536
.section .note.GNU-stack,"",@progbits
