.section .text
.global _start
_start:
    testq $15, %rsp
    jnz fail
    cmpq $2, (%rsp)
    jne fail
    movq 16(%rsp), %rcx
    cmpb $'x', (%rcx)
    jne fail
    cmpb $0, 1(%rcx)
    jne fail
    cmpq $0, zeroed(%rip)
    jne fail

    movl $10000, %eax
    syscall
    cmpq $-38, %rax
    jne fail

    movl $1, %eax
    movl $3, %edi
    leaq message(%rip), %rsi
    movl $message_size, %edx
    syscall
    cmpq $-9, %rax
    jne fail

    movl $1, %eax
    movl $1, %edi
    movl $1, %esi
    movl $1, %edx
    syscall
    cmpq $-14, %rax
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
fail:
    movl $99, %edi
done:
    movl $60, %eax
    syscall
    ud2

.section .rodata
message:
    .ascii "hello from knix\n"
.set message_size, . - message

.section .bss
.lcomm zeroed, 8
.section .note.GNU-stack,"",@progbits
