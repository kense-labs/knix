import os;

fn main() {
    write_stdout("""
        .text
        .globl knix_fixture_compare
        .type knix_fixture_compare, %function
        knix_fixture_compare:
        #if defined(__x86_64__)
            jmp strcmp@PLT
        #elif defined(__aarch64__)
            b strcmp
        #else
        #error Unsupported benchmark architecture
        #endif
        .size knix_fixture_compare, .-knix_fixture_compare
        .section .note.GNU-stack,"",%progbits
        """);
}
