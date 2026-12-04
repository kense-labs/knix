import os;

fn main() {
    write_stdout("""
        .text
        .globl knix_fixture_signal_address, knix_fixture_signal_vector
        .type knix_fixture_signal_address, %function
        knix_fixture_signal_address:
            testl %edi, %edi
            jnz 1f
            leaq knix_fixture_signal_handler(%rip), %rax
            ret
        1:  leaq knix_fixture_invalid_signal_context(%rip), %rax
            ret
        .size knix_fixture_signal_address, .-knix_fixture_signal_address

        # The handler enters asynchronously while the exported K fixture is active.
        .type knix_fixture_signal_handler, %function
        knix_fixture_signal_handler:
            cmpl %edi, (%rsi)
            jne 3f
            cmpl $1, 16(%rsi)
            jne 3f
            movq %rdx, %r8
            cmpl $10, %edi
            jne 1f
            cmpl $-6, 8(%rsi)
            jne 3f
            cmpq $0, 296(%r8) # uc_sigmask
            jne 3f
            cmpq $0, 224(%r8) # uc_mcontext.fpregs
            je 3f
            call .Lread_mask
            cmpq $0xa00, %rax  # SIGUSR1 and the action's SIGUSR2 mask
            jne 3f
            movq $42, 144(%r8) # uc_mcontext.gregs[REG_RAX]
            ret
        1:  cmpl $13, %edi
            jne 3f
            cmpl $0, 8(%rsi)
            jne 3f
            call .Lread_mask
            cmpq $0x1000, %rax # SIGPIPE
            jne 3f
            cmpq $-32, 144(%r8)
            jne 3f
            movq $43, 144(%r8)
        3:  ret
        .Lread_mask:
            pushq $0
            movl $14, %eax     # rt_sigprocmask
            xorl %edi, %edi
            xorl %esi, %esi
            movq %rsp, %rdx
            movl $8, %r10d
            syscall
            popq %rax
            ret
        .size knix_fixture_signal_handler, .-knix_fixture_signal_handler

        .type knix_fixture_invalid_signal_context, %function
        knix_fixture_invalid_signal_context:
            movq $1, 168(%rdx) # uc_mcontext.gregs[REG_RIP]
            ret
        .size knix_fixture_invalid_signal_context, .-knix_fixture_invalid_signal_context

        .type knix_fixture_signal_vector, %function
        knix_fixture_signal_vector:
            movl $0x12345678, %eax
            movd %eax, %xmm3
            movl $234, %eax
            movl $1, %edi
            movl $1, %esi
            movl $10, %edx
            syscall
            cmpq $42, %rax
            jne 2f
            movd %xmm3, %edx
            xorl %eax, %eax
            cmpl $0x12345678, %edx
            sete %al
            ret
        2:  xorl %eax, %eax
            ret
        .size knix_fixture_signal_vector, .-knix_fixture_signal_vector
        .section .note.GNU-stack,"",%progbits
        """);
}
