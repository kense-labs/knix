import os;

fn main() {
    write_stdout("""
        .text
        .globl knix_fixture_caught_signal
        .type knix_fixture_caught_signal, %function
        knix_fixture_caught_signal:
            leaq .Lcatch(%rip), %rax
            ret
        .size knix_fixture_caught_signal, .-knix_fixture_caught_signal

        .type .Lcatch, %function
        .Lcatch:
            ret
        .size .Lcatch, .-.Lcatch
        .section .note.GNU-stack,"",%progbits
        """);
}
