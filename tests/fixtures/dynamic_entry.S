.section .text
.global _start
_start:
    cmpl $0x4b4e4958, %r13d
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
    .ascii "ELF interpreter handoff passed\n"
.set message_size, . - message
.section .note.GNU-stack,"",@progbits
