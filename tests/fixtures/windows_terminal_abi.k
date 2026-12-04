import os;

fn main() {
    write_stdout("""
        .text
        .globl k_abort
        .type k_abort, %function
        k_abort:
            jmp k_panic
        .size k_abort, .-k_abort
        .section .note.GNU-stack,"",%progbits
        """);
}
