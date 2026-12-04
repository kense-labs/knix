import os;

fn main() {
    write_stdout("""
        .text
        .globl knix_fault_handler, knix_fault_restorer, knix_fault_trigger, knix_fault_read
        knix_fault_handler:
            movq %rdi, .Lobserved(%rip)
            leaq .Lhandler(%rip), %rax
            ret
        knix_fault_restorer:
            leaq .Lrestore(%rip), %rax
            ret
        knix_fault_read:
            movq (%rdi), %rax
            ret

        knix_fault_trigger:
            movq .Lobserved(%rip), %r8
            leaq .Ldone(%rip), %r9
            movq %r9, 80(%r8)
            cmpq $0, %rdi
            je .Ldivide
            cmpq $1, %rdi
            je .Loverflow
            cmpq $2, %rdi
            je .Lfloat
            cmpq $3, %rdi
            je .Lread
            cmpq $4, %rdi
            je .Lincrement
            cmpq $5, %rdi
            je .Lundefined
            cmpq $6, %rdi
            je .Lbreakpoint
            cmpq $7, %rdi
            je .Lhalt
            .byte 0xc5,0xf8,0x77  # vzeroupper, outside the guest instruction profile
            ret

        .Ldivide:
            leaq .Ldivide_ip(%rip), %r9
            movq %r9, 72(%r8)
            xorl %edx, %edx
            xorl %ecx, %ecx
            movl $17, %eax
        .Ldivide_ip:
            divq %rcx
            jmp .Ldone
        .Loverflow:
            leaq .Loverflow_ip(%rip), %r9
            movq %r9, 72(%r8)
            movl $1, %edx
            movl $1, %ecx
            xorl %eax, %eax
        .Loverflow_ip:
            divq %rcx
            jmp .Ldone
        .Lfloat:
            leaq .Lfloat_ip(%rip), %r9
            movq %r9, 72(%r8)
            leaq .Lfloat_return(%rip), %r9
            movq %r9, 80(%r8)
            subq $520, %rsp
            fxsave (%rsp)
            movl 24(%rsp), %eax
            movl %eax, 512(%rsp)
            movl $0x1d80, 24(%rsp)
            fxrstor (%rsp)
            movsd .Lone(%rip), %xmm0
            testq %rsi, %rsi
            jz .Lfloat_ip
            xorpd %xmm1, %xmm1
            leaq .Lfloat_register_ip(%rip), %r9
            movq %r9, 72(%r8)
        .Lfloat_register_ip:
            divsd %xmm1, %xmm0
            jmp .Lfloat_return
        .Lfloat_ip:
            divsd .Lzero(%rip), %xmm0
        .Lfloat_return:
            movl 512(%rsp), %eax
            movl %eax, 24(%rsp)
            fxrstor (%rsp)
            addq $520, %rsp
            jmp .Ldone
        .Lread:
            leaq .Lread_ip(%rip), %r9
            movq %r9, 72(%r8)
        .Lread_ip:
            movq (%rsi), %rax
            jmp .Ldone
        .Lincrement:
            leaq .Lincrement_ip(%rip), %r9
            movq %r9, 72(%r8)
            xorl %eax, %eax
        .Lincrement_ip:
            incq (%rsi)
            jmp .Ldone
        .Lundefined:
            leaq .Lundefined_ip(%rip), %r9
            movq %r9, 72(%r8)
        .Lundefined_ip:
            ud2
        .Lbreakpoint:
            leaq .Ldone(%rip), %r9
            movq %r9, 72(%r8)
            movq $0, 80(%r8)
            int3
        .Ldone:
            movl $42, %eax
            ret
        .Lhalt:
            leaq .Lhalt_ip(%rip), %r9
            movq %r9, 72(%r8)
        .Lhalt_ip:
            hlt
        .Lhandler:
            movq .Lobserved(%rip), %r8
            movl 0(%rsi), %eax
            movq %rax, 0(%r8)
            movl 8(%rsi), %eax
            movq %rax, 8(%r8)
            movq 16(%rsi), %rax
            movq %rax, 16(%r8)
            movq 168(%rdx), %rax
            movq %rax, 24(%r8)
            movq %rsp, 32(%r8)
            movq 200(%rdx), %rax
            movq %rax, 40(%r8)
            movq 192(%rdx), %rax
            movq %rax, 48(%r8)
            movq 216(%rdx), %rax
            movq %rax, 56(%r8)
            movq 176(%rdx), %rax
            movq %rax, 64(%r8)
            movq 80(%r8), %rax
            testq %rax, %rax
            jz .Lreturn
            movq %rax, 168(%rdx)
        .Lreturn:
            ret
        .Lrestore:
            movl $15, %eax
            syscall
            ud2

        .section .rodata
        .balign 8
        .Lone: .quad 0x3ff0000000000000
        .Lzero: .quad 0
        .bss
        .balign 8
        .Lobserved: .zero 8
        .section .note.GNU-stack,"",%progbits
        """);
}
