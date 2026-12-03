.section .text
.global _start
_start:
    movq (%rsp), %r12
    movl $56, %eax
    movl $0x50f00, %edi
    leaq stack+65536(%rip), %rsi
    xorl %edx, %edx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    syscall
    testq %rax, %rax
    js fail
    cmpq $1, %r12
    ja stay_alive
    testq %rax, %rax
    jz child
    movl $42, %edi
    jmp done

child:
    movl $1, %eax
    movl $1, %edi
    leaq message(%rip), %rsi
    movl $message_size, %edx
    syscall
    cmpq $message_size, %rax
    jne fail
    movl $17, %edi
    jmp done

stay_alive:
    pause
    jmp stay_alive

fail:
    movl $99, %edi
done:
    movl $60, %eax
    syscall
    ud2

.section .rodata
message:
    .ascii "guest group outlived its leader\n"
.set message_size, . - message
.section .bss
.lcomm stack, 65536
.section .note.GNU-stack,"",@progbits
