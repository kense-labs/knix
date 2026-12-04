import os;

fn main() {
    write_stdout("""
        .text
        .globl k_abort
        .globl k_idxfail
        .type k_abort, %function
        .type k_idxfail, %function
        k_abort:
        k_idxfail:
            mov $231, %eax
            mov $111, %edi
            syscall
            ud2
        .size k_abort, .-k_abort
        .size k_idxfail, .-k_idxfail
        .section .note.GNU-stack,"",%progbits
        """);
}
