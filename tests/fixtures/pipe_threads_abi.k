import os;

fn main() {
    write_stdout("""
        .bss
        .balign 4
        .Lhandled: .zero 4

        .section .rodata
        .balign 16
        .Lpayload:
            .fill 49152, 1, 65
            .fill 32768, 1, 66

        .text
        .globl knix_fixture_pipe_handler, knix_fixture_pipe_handled, knix_fixture_pipe_payload
        .type knix_fixture_pipe_payload, %function
        knix_fixture_pipe_payload:
            leaq .Lpayload(%rip), %rax
            ret
        .size knix_fixture_pipe_payload, .-knix_fixture_pipe_payload

        .type knix_fixture_pipe_handler, %function
        knix_fixture_pipe_handler:
            leaq .Lhandler(%rip), %rax
            ret
        .size knix_fixture_pipe_handler, .-knix_fixture_pipe_handler

        .type knix_fixture_pipe_handled, %function
        knix_fixture_pipe_handled:
            movl .Lhandled(%rip), %eax
            ret
        .size knix_fixture_pipe_handled, .-knix_fixture_pipe_handled

        .type .Lhandler, %function
        .Lhandler:
            cmpl $10, %edi
            je 1f
            cmpl $13, %edi
            jne 2f
        1:  incl .Lhandled(%rip)
        2:  ret
        .size .Lhandler, .-.Lhandler
        .section .note.GNU-stack,"",%progbits
        """);
}
