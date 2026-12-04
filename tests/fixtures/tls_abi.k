import os;

fn main() {
    // Both TLS allocation classes must be set up by the Linux ELF loader.
    write_stdout("""
        .section .tdata,"awT",%progbits
        .balign 4
        .Linitialized:
            .long 7
        .section .tbss,"awT",%nobits
        .balign 4
        .Lzeroed:
            .zero 4

        .text
        .globl knix_fixture_tls_value, knix_fixture_tls_zeroed, knix_fixture_tls_write
        .type knix_fixture_tls_value, %function
        knix_fixture_tls_value:
        #if defined(__x86_64__)
            movl %fs:.Linitialized@TPOFF, %eax
        #elif defined(__aarch64__)
            mrs x1, tpidr_el0
            add x1, x1, :tprel_hi12:.Linitialized
            ldr w0, [x1, :tprel_lo12_nc:.Linitialized]
        #endif
            ret
        .size knix_fixture_tls_value, .-knix_fixture_tls_value

        .type knix_fixture_tls_zeroed, %function
        knix_fixture_tls_zeroed:
        #if defined(__x86_64__)
            movl %fs:.Lzeroed@TPOFF, %eax
        #elif defined(__aarch64__)
            mrs x1, tpidr_el0
            add x1, x1, :tprel_hi12:.Lzeroed
            ldr w0, [x1, :tprel_lo12_nc:.Lzeroed]
        #endif
            ret
        .size knix_fixture_tls_zeroed, .-knix_fixture_tls_zeroed

        .type knix_fixture_tls_write, %function
        knix_fixture_tls_write:
        #if defined(__x86_64__)
            movl %edi, %fs:.Linitialized@TPOFF
        #elif defined(__aarch64__)
            mrs x1, tpidr_el0
            add x1, x1, :tprel_hi12:.Linitialized
            str w0, [x1, :tprel_lo12_nc:.Linitialized]
        #endif
            ret
        .size knix_fixture_tls_write, .-knix_fixture_tls_write
        .section .note.GNU-stack,"",%progbits
        """);
}
