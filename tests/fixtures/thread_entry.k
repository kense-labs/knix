import os;

fn main() {
    // The libc callback initializes a separate K program on the new thread.
    write_stdout("""
        .bss
        .balign 16
        .Lthread_state:
            .zero 256

        .text
        .globl knix_fixture_worker_address, k_rt_stop
        .globl knix_fixture_read_word, knix_fixture_write_word, knix_fixture_thread_state
        .type k_rt_stop, %function
        k_rt_stop:
            ret
        .size k_rt_stop, .-k_rt_stop

        .type knix_fixture_thread_state, %function
        knix_fixture_thread_state:
        #if defined(__x86_64__)
            leaq .Lthread_state(%rip), %rax
        #elif defined(__aarch64__)
            adrp x0, .Lthread_state
            add x0, x0, :lo12:.Lthread_state
        #endif
            ret
        .size knix_fixture_thread_state, .-knix_fixture_thread_state

        .type knix_fixture_worker_address, %function
        knix_fixture_worker_address:
        #if defined(__x86_64__)
            leaq .Lworker(%rip), %rax
        #elif defined(__aarch64__)
            adr x0, .Lworker
        #endif
            ret
        .size knix_fixture_worker_address, .-knix_fixture_worker_address

        .type .Lworker, %function
        .Lworker:
        #if defined(__x86_64__)
            pushq %rdi
            xorl %edi, %edi
            xorl %esi, %esi
            call knix_worker_init
            movq (%rsp), %rdi
            call knix_fixture_worker
            movq %rax, (%rsp)
            call knix_worker_exit
            popq %rax
        #elif defined(__aarch64__)
            stp x0, x30, [sp, #-16]!
            mov w0, #0
            mov x1, #0
            bl knix_worker_init
            ldr x0, [sp]
            bl knix_fixture_worker
            str x0, [sp]
            bl knix_worker_exit
            ldp x0, x30, [sp], #16
        #endif
            ret
        .size .Lworker, .-.Lworker

        .type knix_fixture_read_word, %function
        knix_fixture_read_word:
        #if defined(__x86_64__)
            movl (%rdi), %eax
        #elif defined(__aarch64__)
            ldar w0, [x0]
        #endif
            ret
        .size knix_fixture_read_word, .-knix_fixture_read_word

        .type knix_fixture_write_word, %function
        knix_fixture_write_word:
        #if defined(__x86_64__)
            movl %esi, (%rdi)
        #elif defined(__aarch64__)
            stlr w1, [x0]
        #endif
            ret
        .size knix_fixture_write_word, .-knix_fixture_write_word
        .section .note.GNU-stack,"",%progbits
        """);
}
