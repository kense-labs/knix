import os;

fn main() {
    // Use suffixes of one static table. Only the last entry has data.
    write_stdout("""
        .section .rodata
        .Lbyte:
            .byte 90
        .balign 16
            .zero 16368
            .quad .Lbyte
            .quad 1
        .Lend:
        .text
        .globl knix_writev_tail
        .type knix_writev_tail, %function
        knix_writev_tail:
        #if defined(__x86_64__)
            lea .Lend(%rip), %rax
        #elif defined(__aarch64__)
            adrp x0, .Lend
            add x0, x0, :lo12:.Lend
        #endif
            ret
        .size knix_writev_tail, .-knix_writev_tail
        .section .note.GNU-stack,"",%progbits
        """);
}
