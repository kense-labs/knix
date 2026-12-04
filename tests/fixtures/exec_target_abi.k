import os;

fn main() {
    write_stdout("""
        .text
        .globl knix_fixture_getenv
        .type knix_fixture_getenv, %function
        knix_fixture_getenv:
            jmp getenv@PLT
        .size knix_fixture_getenv, .-knix_fixture_getenv
        .section .note.GNU-stack,"",%progbits
        """);
}
