import os;

fn main() {
    write_stdout("""
        .section .tdata,"awT",%progbits
        .balign 4
        .Lvalue:
            .long 3
        .text
        .globl knix_condition_tls, knix_condition_set_tls
        .type knix_condition_tls, %function
        knix_condition_tls:
        #if defined(__x86_64__)
            movl %fs:.Lvalue@TPOFF, %eax
        #elif defined(__aarch64__)
            mrs x1, tpidr_el0
            add x1, x1, :tprel_hi12:.Lvalue
            ldr w0, [x1, :tprel_lo12_nc:.Lvalue]
        #endif
            ret
        .size knix_condition_tls, .-knix_condition_tls

        .type knix_condition_set_tls, %function
        knix_condition_set_tls:
        #if defined(__x86_64__)
            movl %edi, %fs:.Lvalue@TPOFF
        #elif defined(__aarch64__)
            mrs x1, tpidr_el0
            add x1, x1, :tprel_hi12:.Lvalue
            str w0, [x1, :tprel_lo12_nc:.Lvalue]
        #endif
            ret
        .size knix_condition_set_tls, .-knix_condition_set_tls
        .section .note.GNU-stack,"",%progbits
        """);
}
