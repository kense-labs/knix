import os;

fn main() {
    write_stdout("""
        .text
        .globl knix_fixture_timer_handler, knix_fixture_timer_restorer, knix_fixture_timer_count
        .globl knix_fixture_timer_record, knix_fixture_timer_spin, knix_fixture_timer_thread
        knix_fixture_timer_handler:
            leaq .Lhandler(%rip), %rax
            ret
        knix_fixture_timer_restorer:
            leaq .Lrestore(%rip), %rax
            ret
        knix_fixture_timer_count:
            movq .Lcount(%rip), %rax
            ret
        knix_fixture_timer_record:
            shlq $6, %rdi
            leaq .Lrecords(%rip), %r8
            addq %rdi, %r8
            movq 0(%r8), %rax
            movq %rax, 0(%rsi)
            movq 8(%r8), %rax
            movq %rax, 8(%rsi)
            movq 16(%r8), %rax
            movq %rax, 16(%rsi)
            movq 24(%r8), %rax
            movq %rax, 24(%rsi)
            movq 32(%r8), %rax
            movq %rax, 32(%rsi)
            movq 40(%r8), %rax
            movq %rax, 40(%rsi)
            ret
        knix_fixture_timer_spin:
            leaq .Lafter_spin(%rip), %rax
            movq %rax, .Lescape(%rip)
        .Lspin:
            jmp .Lspin
        .Lafter_spin:
            ret
        knix_fixture_timer_thread:
            movq %rdx, %r9
            movq %rsi, %r10
            movq %rdi, %rsi
            xorl %edx, %edx
            xorl %r8d, %r8d
            movl $0x250f00, %edi
            movl $56, %eax
            syscall
            testq %rax, %rax
            jnz .Lparent
            leaq .Ldelay(%rip), %rdi
            xorl %esi, %esi
            movl $35, %eax
            syscall
            movq %rax, (%r9)
            xorl %edi, %edi
            movl $60, %eax
            syscall
            ud2
        .Lparent:
            ret

        .Lhandler:
            movq .Lcount(%rip), %rax
            addq $1, .Lcount(%rip)
            cmpq $8, %rax
            jae .Lafter_record
            shlq $6, %rax
            leaq .Lrecords(%rip), %r8
            addq %rax, %r8
            movl 0(%rsi), %eax
            movq %rax, 0(%r8)
            movl 8(%rsi), %eax
            movq %rax, 8(%r8)
            movl 16(%rsi), %eax
            movq %rax, 16(%r8)
            movl 20(%rsi), %eax
            movq %rax, 24(%r8)
            movq 24(%rsi), %rax
            movq %rax, 32(%r8)
            movl $186, %eax
            syscall
            movq %rax, 40(%r8)
        .Lafter_record:
            movq .Lescape(%rip), %rax
            testq %rax, %rax
            jz .Lhandler_ret
            movq %rax, 168(%rdx)
            movq $0, .Lescape(%rip)
        .Lhandler_ret:
            ret
        .Lrestore:
            movl $15, %eax
            syscall
            ud2
        .section .rodata
        .balign 8
        .Ldelay:
            .quad 0, 700000000
        .bss
        .balign 8
        .Lcount:
            .zero 8
        .Lescape:
            .zero 8
        .Lrecords:
            .zero 512
        .section .note.GNU-stack,"",%progbits
        """);
}
