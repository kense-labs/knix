import os;

fn main() {
    // The fixed-storage fixture has no K region allocator. Keep 1024 iovecs in BSS.
    write_stdout("""
        .bss
        .balign 16
        knix_quota_table:
            .zero 16384
        .text
        .globl knix_fixture_last_span
        .type knix_fixture_last_span, %function
        knix_fixture_last_span:
        #if defined(__x86_64__)
            lea knix_quota_table(%rip), %rax
            mov %rdi, 16368(%rax)
            movq $1, 16376(%rax)
        #elif defined(__aarch64__)
            mov x1, x0
            adrp x0, knix_quota_table
            add x0, x0, :lo12:knix_quota_table
            str x1, [x0, #16368]
            mov x1, #1
            str x1, [x0, #16376]
        #endif
            ret
        .size knix_fixture_last_span, .-knix_fixture_last_span
        .section .note.GNU-stack,"",%progbits
        """);
}
