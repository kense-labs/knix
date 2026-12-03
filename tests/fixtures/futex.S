.section .text
.global _start
_start:
    movl $101, %r15d
    movl $202, %eax
    leaq word(%rip), %rdi
    movl $128, %esi
    movl $1, %edx
    xorl %r10d, %r10d
    syscall
    cmpq $-11, %rax
    jne fail

    movl $102, %r15d
    movl $228, %eax
    movl $1, %edi
    leaq start_time(%rip), %rsi
    syscall
    testq %rax, %rax
    jnz fail
    movl $202, %eax
    leaq word(%rip), %rdi
    movl $128, %esi
    xorl %edx, %edx
    leaq relative_timeout(%rip), %r10
    syscall
    cmpq $-110, %rax
    jne fail
    movl $228, %eax
    movl $1, %edi
    leaq end_time(%rip), %rsi
    syscall
    testq %rax, %rax
    jnz fail
    movq end_time(%rip), %rax
    subq start_time(%rip), %rax
    imulq $1000000000, %rax, %rax
    addq end_time+8(%rip), %rax
    subq start_time+8(%rip), %rax
    cmpq $20000000, %rax
    jb fail

    movl $103, %r15d
    movl $56, %eax
    movl $0x350f00, %edi
    leaq child_stack+65536(%rip), %rsi
    leaq tid(%rip), %rdx
    leaq tid(%rip), %r10
    xorl %r8d, %r8d
    syscall
    testq %rax, %rax
    js fail
    jz worker

wake_wrong:
    movl $104, %r15d
    movl $202, %eax
    leaq word(%rip), %rdi
    movl $138, %esi
    movl $1, %edx
    movl $2, %r9d
    syscall
    testq %rax, %rax
    jnz fail

wake_right:
    movl $105, %r15d
    movl $202, %eax
    leaq word(%rip), %rdi
    movl $138, %esi
    movl $1, %edx
    movl $1, %r9d
    syscall
    testq %rax, %rax
    je wake_right
    cmpq $1, %rax
    jne fail

join:
    movl $106, %r15d
    movl tid(%rip), %edx
    testl %edx, %edx
    jz joined
    movl $202, %eax
    leaq tid(%rip), %rdi
    xorl %esi, %esi
    xorl %r10d, %r10d
    syscall
    testq %rax, %rax
    je join
    cmpq $-11, %rax
    jne fail
    jmp join

joined:
    movl $107, %r15d
    cmpl $1, finished(%rip)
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

worker:
    movl $108, %r15d
    movl $202, %eax
    leaq word(%rip), %rdi
    movl $137, %esi
    xorl %edx, %edx
    xorl %r10d, %r10d
    movl $1, %r9d
    syscall
    testq %rax, %rax
    jnz fail
    movl $1, finished(%rip)
    movl $60, %eax
    xorl %edi, %edi
    syscall
    ud2

fail:
    movl %r15d, %edi
done:
    movl $231, %eax
    syscall
    ud2

.section .rodata
.balign 8
relative_timeout:
    .quad 0, 25000000
message:
    .ascii "guest futex wait and wake passed\n"
.set message_size, . - message

.section .bss
.balign 8
word:
    .zero 4
tid:
    .zero 4
finished:
    .zero 4
.balign 8
start_time:
    .zero 16
end_time:
    .zero 16
.lcomm child_stack, 65536
.section .note.GNU-stack,"",@progbits
