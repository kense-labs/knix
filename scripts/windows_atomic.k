import os;

fn main() {
    write_stdout("""
        .text
        .globl knix_windows_compare_exchange_word
        knix_windows_compare_exchange_word:
            movl %edx, %eax
            lock cmpxchgl %r8d, (%rcx)
            retq
        .globl knix_windows_byte_address
        knix_windows_byte_address:
            movq %rcx, %rax
            retq
        """);
}
