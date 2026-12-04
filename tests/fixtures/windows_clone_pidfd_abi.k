import os;

fn main() {
    write_stdout("""
        .text
        .globl knix_clone_pidfd_thread, knix_clone3_pidfd_thread
        .type knix_clone_pidfd_thread, @function
        knix_clone_pidfd_thread:
            xorl %r10d, %r10d
            xorl %r8d, %r8d
            movl $56, %eax
            syscall
            jmp 1f
        .size knix_clone_pidfd_thread, .-knix_clone_pidfd_thread

        .type knix_clone3_pidfd_thread, @function
        knix_clone3_pidfd_thread:
            movl $435, %eax
            syscall
        1:  testq %rax, %rax
            jne 2f
            xorl %edi, %edi
            movl $60, %eax
            syscall
            ud2
        2:  ret
        .size knix_clone3_pidfd_thread, .-knix_clone3_pidfd_thread
        .section .note.GNU-stack,"",@progbits
        """);
}
