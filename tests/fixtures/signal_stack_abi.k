import os;

fn main() {
    // A signal can arrive during K execution. The callback cannot enter K's program runtime.
    write_stdout("""
        #if !defined(__aarch64__)
        #error This signal callback is exercised on AArch64
        #endif
        .bss
        .balign 8
        .Lsignal_state:
            .zero 24
        .balign 16
        .Lalternate:
            .zero 65536

        .text
        .globl knix_fixture_signal_base, knix_fixture_signal_handler, knix_fixture_signal_delivered
        .type knix_fixture_signal_base, %function
        knix_fixture_signal_base:
            adrp x0, .Lalternate
            add x0, x0, :lo12:.Lalternate
            ret
        .size knix_fixture_signal_base, .-knix_fixture_signal_base

        .type knix_fixture_signal_handler, %function
        knix_fixture_signal_handler:
            adrp x3, .Lsignal_state
            add x3, x3, :lo12:.Lsignal_state
            stp x1, x2, [x3]
            str w0, [x3, #16]
            adr x0, .Lhandler
            ret
        .size knix_fixture_signal_handler, .-knix_fixture_signal_handler

        .type knix_fixture_signal_delivered, %function
        knix_fixture_signal_delivered:
            adrp x0, .Lsignal_state
            add x0, x0, :lo12:.Lsignal_state
            ldr w0, [x0, #20]
            ret
        .size knix_fixture_signal_delivered, .-knix_fixture_signal_delivered

        .type .Lhandler, %function
        .Lhandler:
            cmp w0, #10
            b.ne 1f
            cbz x2, 1f
            adrp x3, .Lsignal_state
            add x3, x3, :lo12:.Lsignal_state
            ldr w4, [x1, #16]
            ldr w5, [x3, #16]
            cmp w4, w5
            b.ne 1f
            ldp x4, x5, [x3]
            cmp sp, x4
            b.lo 1f
            cmp sp, x5
            b.hs 1f
            mov w4, #1
            str w4, [x3, #20]
        1:  ret
        .size .Lhandler, .-.Lhandler
        .section .note.GNU-stack,"",%progbits
        """);
}
