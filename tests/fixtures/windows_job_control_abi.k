import os;

fn main() {
    write_stdout("""
        .text
        .globl knix_fixture_job_handler, knix_fixture_job_notice
        .type knix_fixture_job_handler, %function
        knix_fixture_job_handler:
            leaq .Lhandler(%rip), %rax
            ret
        .size knix_fixture_job_handler, .-knix_fixture_job_handler
        .type .Lhandler, %function
        .Lhandler:
            movl %edi, .Lnotice(%rip)
            movl 8(%rsi), %eax
            movl %eax, .Lnotice+4(%rip)
            movl 16(%rsi), %eax
            movl %eax, .Lnotice+8(%rip)
            movl 24(%rsi), %eax
            movl %eax, .Lnotice+12(%rip)
            ret
        .size .Lhandler, .-.Lhandler
        .type knix_fixture_job_notice, %function
        knix_fixture_job_notice:
            movq .Lnotice(%rip), %rax
            movq %rax, (%rdi)
            movq .Lnotice+8(%rip), %rax
            movq %rax, 8(%rdi)
            ret
        .size knix_fixture_job_notice, .-knix_fixture_job_notice
        .bss
        .balign 8
        .Lnotice:
            .zero 16
        .section .note.GNU-stack,"",%progbits
        """);
}
