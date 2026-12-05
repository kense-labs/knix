import os;

namespace knix_fixture_futex_abi;

fn main() { emit_handler(); }

fn emit_handler() {
    write_stdout("""
        .bss
        .balign 4
        .Lhandled:
            .zero 4

        .text
        .globl knix_fixture_futex_handler, knix_fixture_futex_handled
        .type knix_fixture_futex_handler, %function
        knix_fixture_futex_handler:
        #if defined(__x86_64__)
            leaq .Lhandler(%rip), %rax
        #elif defined(__aarch64__)
            adr x0, .Lhandler
        #endif
            ret
        .size knix_fixture_futex_handler, .-knix_fixture_futex_handler

        .type knix_fixture_futex_handled, %function
        knix_fixture_futex_handled:
        #if defined(__x86_64__)
            movl .Lhandled(%rip), %eax
        #elif defined(__aarch64__)
            adrp x0, .Lhandled
            ldr w0, [x0, :lo12:.Lhandled]
        #endif
            ret
        .size knix_fixture_futex_handled, .-knix_fixture_futex_handled

        .type .Lhandler, %function
        .Lhandler:
        #if defined(__x86_64__)
            cmpl $10, %edi
            jne 1f
            movl $1, .Lhandled(%rip)
        #elif defined(__aarch64__)
            cmp w0, #10
            b.ne 1f
            adrp x0, .Lhandled
            mov w1, #1
            str w1, [x0, :lo12:.Lhandled]
        #endif
        1:  ret
        .size .Lhandler, .-.Lhandler
        .section .note.GNU-stack,"",%progbits
        """);
}
