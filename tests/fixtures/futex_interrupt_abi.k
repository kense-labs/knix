import os;

fn main() {
    write_stdout("""
        #if !defined(__aarch64__)
        #error This signal callback is exercised on AArch64
        #endif
        .bss
        .balign 4
        .Lhandled:
            .zero 4

        .text
        .globl knix_fixture_futex_handler, knix_fixture_futex_handled
        .type knix_fixture_futex_handler, %function
        knix_fixture_futex_handler:
            adr x0, .Lhandler
            ret
        .size knix_fixture_futex_handler, .-knix_fixture_futex_handler

        .type knix_fixture_futex_handled, %function
        knix_fixture_futex_handled:
            adrp x0, .Lhandled
            ldr w0, [x0, :lo12:.Lhandled]
            ret
        .size knix_fixture_futex_handled, .-knix_fixture_futex_handled

        .type .Lhandler, %function
        .Lhandler:
            cmp w0, #10
            b.ne 1f
            adrp x0, .Lhandled
            mov w1, #1
            str w1, [x0, :lo12:.Lhandled]
        1:  ret
        .size .Lhandler, .-.Lhandler
        .section .note.GNU-stack,"",%progbits
        """);
}
