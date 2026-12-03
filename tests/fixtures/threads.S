.section .text
.global _start
_start:
    movl $39, %eax
    syscall
    movl %eax, process_id(%rip)
    movl $186, %eax
    syscall
    movl %eax, leader_tid(%rip)
    movl $158, %eax
    movl $0x1002, %edi
    leaq leader_tls(%rip), %rsi
    syscall
    testq %rax, %rax
    jnz fail
    movl $0x12345678, %eax
    movd %eax, %xmm0
    fld1

    movl $56, %eax
    movl $0x13d0f00, %edi
    leaq thread_stack+65536(%rip), %rsi
    leaq parent_tid(%rip), %rdx
    leaq child_tid(%rip), %r10
    leaq child_tls(%rip), %r8
    syscall
    testq %rax, %rax
    js fail
    jz child

    cmpl %eax, parent_tid(%rip)
    jne fail
    cmpl leader_tid(%rip), %eax
    je fail
wait_ready:
    pause
    cmpl $0, ready(%rip)
    je wait_ready
    movl parent_tid(%rip), %eax
    cmpl %eax, child_tid(%rip)
    jne fail
    movabsq $0x8877665544332211, %rax
    cmpq %fs:0, %rax
    jne fail
    movd %xmm0, %eax
    cmpl $0x12345678, %eax
    jne fail
    fistpl leader_float(%rip)
    cmpl $1, leader_float(%rip)
    jne fail
    movl $1, release(%rip)
wait_end:
    pause
    cmpl $0, child_tid(%rip)
    jne wait_end

    movl $1, %eax
    movl $1, %edi
    leaq message(%rip), %rsi
    movl $message_size, %edx
    syscall
    cmpq $message_size, %rax
    jne fail
    movl $42, %edi
    jmp done

child:
    movabsq $0x1122334455667788, %rax
    cmpq %fs:0, %rax
    jne fail
    movl $39, %eax
    syscall
    cmpl process_id(%rip), %eax
    jne fail
    movl $186, %eax
    syscall
    cmpl parent_tid(%rip), %eax
    jne fail
    cmpl child_tid(%rip), %eax
    jne fail
    movl $0x87654321, %eax
    movd %eax, %xmm0
    fninit
    fldz
    movl $1, ready(%rip)
wait_release:
    pause
    cmpl $0, release(%rip)
    je wait_release
    movabsq $0x1122334455667788, %rax
    cmpq %fs:0, %rax
    jne fail
    movd %xmm0, %eax
    cmpl $0x87654321, %eax
    jne fail
    fistpl child_float(%rip)
    cmpl $0, child_float(%rip)
    jne fail
    movl $60, %eax
    movl $17, %edi
    syscall
    ud2

fail:
    movl $99, %edi
done:
    movl $231, %eax
    syscall
    ud2

.section .rodata
message:
    .ascii "guest threads and TLS passed\n"
.set message_size, . - message

.section .data
.balign 8
leader_tls:
    .quad 0x8877665544332211
child_tls:
    .quad 0x1122334455667788

.section .bss
.lcomm process_id, 4
.lcomm leader_tid, 4
.lcomm parent_tid, 4
.lcomm child_tid, 4
.lcomm ready, 4
.lcomm release, 4
.lcomm leader_float, 4
.lcomm child_float, 4
.lcomm thread_stack, 65536
.section .note.GNU-stack,"",@progbits
