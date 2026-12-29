// SysV host adapter for the frame layout in shim/x86_64/sfi_emit.k.
// No Linux guest address is used as a host stack or native entry point.
.text
.p2align 4
.globl _knix_darwin_x64_block
_knix_darwin_x64_block:
    pushq %rbp
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $1304, %rsp
    fxsave64 768(%rsp)
    movq %rdi, 1280(%rsp)
    movq %rsi, %rax
    movq %rdi, %rsi
    movq %rsp, %rdi
    movl $96, %ecx
    rep movsq
    movq %rax, 256(%rsp)
    movq %rdx, 312(%rsp)
    leaq Lknix_exit(%rip), %rax
    movq %rax, 104(%rsp)
    ldmxcsr 52(%rsp)
    .irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
    movdqu 416+16*\n(%rsp), %xmm\n
    .endr
    movl 68(%rsp), %eax
    pushq %rax
    popfq
    movq 120(%rsp), %rax
    movq 128(%rsp), %rcx
    movq 136(%rsp), %rdx
    movq 144(%rsp), %rbx
    movq 160(%rsp), %rbp
    movq 168(%rsp), %rsi
    movq 176(%rsp), %rdi
    movq 184(%rsp), %r8
    movq 192(%rsp), %r9
    movq 200(%rsp), %r10
    movq 208(%rsp), %r11
    movq 216(%rsp), %r12
    movq 224(%rsp), %r13
    movq 232(%rsp), %r14
    movq 240(%rsp), %r15
    jmpq *256(%rsp)
Lknix_exit:
    movq %rax, 120(%rsp)
    movq %rcx, 128(%rsp)
    movq %rdx, 136(%rsp)
    movq %rbx, 144(%rsp)
    movq %rbp, 160(%rsp)
    movq %rsi, 168(%rsp)
    movq %rdi, 176(%rsp)
    movq %r8, 184(%rsp)
    movq %r9, 192(%rsp)
    movq %r10, 200(%rsp)
    movq %r11, 208(%rsp)
    movq %r12, 216(%rsp)
    movq %r13, 224(%rsp)
    movq %r14, 232(%rsp)
    movq %r15, 240(%rsp)
    pushfq
    popq %rax
    cld
    movl %eax, 68(%rsp)
    stmxcsr 52(%rsp)
    .irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
    movdqu %xmm\n, 416+16*\n(%rsp)
    .endr
    fxrstor64 768(%rsp)
    movq %rsp, %rsi
    movq 1280(%rsp), %rdi
    movl $96, %ecx
    rep movsq
    addq $1304, %rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    popq %rbp
    retq
