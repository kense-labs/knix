import os;

fn main() {
    // The guest fixture verifies the CPU's access to a mapped address.
    write_stdout("""
        .text
        .globl knix_fixture_load_byte, knix_fixture_store_byte
        .type knix_fixture_load_byte, %function
        knix_fixture_load_byte:
        #if defined(__x86_64__)
            movzbl (%rdi), %eax
        #elif defined(__aarch64__)
            ldrb w0, [x0]
        #endif
            ret
        .size knix_fixture_load_byte, .-knix_fixture_load_byte

        .type knix_fixture_store_byte, %function
        knix_fixture_store_byte:
        #if defined(__x86_64__)
            movb %sil, (%rdi)
        #elif defined(__aarch64__)
            strb w1, [x0]
        #endif
            ret
        .size knix_fixture_store_byte, .-knix_fixture_store_byte
        .section .note.GNU-stack,"",%progbits
        """);
}
