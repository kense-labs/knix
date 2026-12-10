import os;

fn main() {
    write_stdout("""
        .text
        .globl knix_o20_sig_handler, knix_o20_sig_restorer, knix_o20_sig_count
        #if defined(__x86_64__)
        knix_o20_sig_handler:
            leaq .Lo20_handler(%rip), %rax
            ret
        knix_o20_sig_restorer:
            leaq .Lo20_restore(%rip), %rax
            ret
        knix_o20_sig_count:
            movq .Lo20_count(%rip), %rax
            ret
        .Lo20_handler:
            addq $1, .Lo20_count(%rip)
            ret
        .Lo20_restore:
            movl $15, %eax
            syscall
            ud2
        #elif defined(__aarch64__)
        knix_o20_sig_handler:
            adrp x0, .Lo20_handler
            add x0, x0, :lo12:.Lo20_handler
            ret
        knix_o20_sig_restorer:
            adrp x0, .Lo20_restore
            add x0, x0, :lo12:.Lo20_restore
            ret
        knix_o20_sig_count:
            adrp x1, .Lo20_count
            ldr x0, [x1, :lo12:.Lo20_count]
            ret
        .Lo20_handler:
            adrp x1, .Lo20_count
            ldr x0, [x1, :lo12:.Lo20_count]
            add x0, x0, #1
            str x0, [x1, :lo12:.Lo20_count]
            ret
        .Lo20_restore:
            mov x8, #139
            svc #0
            brk #0
        #endif
        .bss
        .balign 8
        .Lo20_count:
            .quad 0
        .section .note.GNU-stack,"",%progbits
        """);
}
