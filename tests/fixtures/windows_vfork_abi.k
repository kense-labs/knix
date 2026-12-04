import os;

fn main() {
    write_stdout("""
        .text
        .globl knix_fixture_locked_bits
        .type knix_fixture_locked_bits, %function
        knix_fixture_locked_bits:
            lock btsl $5, (%rdi)
            jc .Lbit_failure
            btl $5, (%rdi)
            jnc .Lbit_failure
            lock btrl $5, (%rdi)
            jnc .Lbit_failure
            btl $5, (%rdi)
            jc .Lbit_failure
            lock btcl $10, (%rdi)
            jc .Lbit_failure
            movl $1, %eax
            ret
        .Lbit_failure:
            xorl %eax, %eax
            ret
        .size knix_fixture_locked_bits, .-knix_fixture_locked_bits

        .globl knix_fixture_vfork, knix_fixture_vfork_clone3, knix_fixture_vfork_peer
        .type knix_fixture_vfork, %function
        knix_fixture_vfork:
            movq %rdi, %r8
            movq %rdx, %r9
            movl $58, %eax
            syscall
            testq %rax, %rax
            jnz .Lparent
            testq %rsi, %rsi
            jne .Lchild_exec
            movb $'v', (%r8)
            movq %r8, %rdi
            movl $4096, %esi
            movl $1, %edx
            movl $10, %eax
            syscall
            testq %rax, %rax
            jne .Lbad_protection
            movl $7, %edi
            jmp .Lexit
        .Lchild_exec:
            movq %rsi, %r10
            movl $1, (%r8)
            leaq 4(%r8), %rdi
            movl $218, %eax
            syscall
            movl $1, %edi
            movq %r9, %rsi
            xorl %edx, %edx
            movl $59, %eax
            syscall
            cmpq $-14, %rax
            jne .Lbad_exec
            movl $2, (%r8)
            movq %r10, %rdi
            movl $59, %eax
            syscall
        .Lbad_exec:
            movl $63, %edi
            jmp .Lexit
        .Lbad_protection:
            movl $64, %edi
            jmp .Lexit
        .Lparent:
            ret
        .size knix_fixture_vfork, .-knix_fixture_vfork

        .type knix_fixture_vfork_clone3, %function
        knix_fixture_vfork_clone3:
            movq %rcx, %r8
            movq %rdx, %r9
            movl $435, %eax
            syscall
            testq %rax, %rax
            jnz .Lclone_parent
            cmpq %r8, %rsp
            jne .Lbad_stack
            movq 16(%rdi), %rsi
            movl $186, %eax
            syscall
            cmpl %eax, (%rsi)
            jne .Lbad_tid
            subq $32, %rsp
            movl $13, %eax
            movl $10, %edi
            xorl %esi, %esi
            movq %rsp, %rdx
            movl $8, %r10d
            syscall
            testq %rax, %rax
            jne .Lbad_handler
            cmpq $0, (%rsp)
            jne .Lbad_handler
            movl $3, (%r9)
            movl $9, %edi
            movl $231, %eax
            syscall
            ud2
        .Lbad_stack:
            movl $72, %edi
            jmp .Lexit
        .Lbad_tid:
            movl $73, %edi
            jmp .Lexit
        .Lbad_handler:
            movl $74, %edi
            jmp .Lexit
        .Lclone_parent:
            ret
        .size knix_fixture_vfork_clone3, .-knix_fixture_vfork_clone3

        .type knix_fixture_vfork_peer, %function
        knix_fixture_vfork_peer:
            movq %rdi, %r8
            movq %rsi, %r9
            movq %rdx, %r10
            movl $58, %eax
            syscall
            testq %rax, %rax
            jnz .Lpeer_parent
            movl $1, (%r8)
            movb $'r', 4(%r8)
            leaq 4(%r8), %rsi
            movq %r9, %rdi
            movl $1, %edx
            movl $1, %eax
            syscall
            cmpq $1, %rax
            jne .Lpeer_failure
            movq %r10, %rdi
            xorl %eax, %eax
            syscall
            cmpq $1, %rax
            jne .Lpeer_failure
            cmpb $'x', 4(%r8)
            jne .Lpeer_failure
            cmpl $2, (%r8)
            jne .Lpeer_failure
            movl $3, (%r8)
            movl $12, %edi
            jmp .Lexit
        .Lpeer_failure:
            movl $85, %edi
            jmp .Lexit
        .Lpeer_parent:
            ret
        .size knix_fixture_vfork_peer, .-knix_fixture_vfork_peer

        .Lexit:
            movl $60, %eax
            syscall
            ud2
        .balign 16, 0xcc
        .section .note.GNU-stack,"",%progbits
        """);
}
