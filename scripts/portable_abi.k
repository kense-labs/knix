import os;

fn main() {
    write_stdout("""
        #if defined(__APPLE__)
        #define PREFIX(name) _##name
        #define SYMBOL(name) PREFIX(name)
        #define ERRNO __error
        #define HOST 1
        #elif defined(__linux__)
        #define SYMBOL(name) name
        #define ERRNO __errno_location
        #if defined(__aarch64__)
        #define HOST 2
        #else
        #define HOST 3
        #endif
        #else
        #error Unsupported Knix POSIX file ABI
        #endif

        .text
        .globl SYMBOL(knix_portable_host), SYMBOL(knix_portable_open), SYMBOL(knix_portable_metadata)
        .globl SYMBOL(knix_portable_read), SYMBOL(knix_portable_errno)
        #if defined(__x86_64__)
        SYMBOL(knix_portable_host):
            movl $HOST, %eax
            ret
        SYMBOL(knix_portable_open):
            xorl %eax, %eax
            jmp SYMBOL(open)
        SYMBOL(knix_portable_metadata):
        #if defined(__APPLE__)
            jmp _fstat$INODE64
        #else
            jmp SYMBOL(fstat)
        #endif
        SYMBOL(knix_portable_read):
            jmp SYMBOL(pread)
        SYMBOL(knix_portable_errno):
            subq $8, %rsp
            call SYMBOL(ERRNO)
            movl (%rax), %eax
            addq $8, %rsp
            ret
        #elif defined(__aarch64__) || defined(__arm64__)
        SYMBOL(knix_portable_host):
            mov w0, #HOST
            ret
        SYMBOL(knix_portable_open):
            b SYMBOL(open)
        SYMBOL(knix_portable_metadata):
            b SYMBOL(fstat)
        SYMBOL(knix_portable_read):
            b SYMBOL(pread)
        SYMBOL(knix_portable_errno):
            str x30, [sp, #-16]!
            bl SYMBOL(ERRNO)
            ldr w0, [x0]
            ldr x30, [sp], #16
            ret
        #else
        #error Unsupported Knix POSIX architecture
        #endif

        #if defined(KNIX_PORTABLE_NO_KERNEL)
        .globl SYMBOL(knix_host_buffer_address), SYMBOL(knix_linux_machine), SYMBOL(knix_linux_syscall)
        SYMBOL(knix_host_buffer_address):
        #if defined(__x86_64__)
            movq %rdi, %rax
        #endif
            ret
        SYMBOL(knix_linux_machine):
        #if defined(__x86_64__)
            xorl %eax, %eax
        #else
            mov w0, #0
        #endif
            ret
        SYMBOL(knix_linux_syscall):
        #if defined(__x86_64__)
            movq $-38, %rax
        #else
            mov x0, #-38
        #endif
            ret
        #endif

        #if !defined(__APPLE__)
        .section .note.GNU-stack,"",%progbits
        #endif
        """);
}
