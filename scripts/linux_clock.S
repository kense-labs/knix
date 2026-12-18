// Linux x86-64 time ABI for old dynamically linked guests. Route the calls
// through the ordinary guest gettimeofday handler, just like newer libc.
.text
.globl __vdso_gettimeofday
.type __vdso_gettimeofday, @function
__vdso_gettimeofday:
    mov $96, %eax
    syscall
    ret
.size __vdso_gettimeofday, .-__vdso_gettimeofday
.globl __vdso_time
.type __vdso_time, @function
__vdso_time:
    push %rdi
    sub $16, %rsp
    mov %rsp, %rdi
    xor %esi, %esi
    mov $96, %eax
    syscall
    test %rax, %rax
    js 1f
    mov (%rsp), %rax
    mov 16(%rsp), %rdi
    test %rdi, %rdi
    jz 1f
    mov %rax, (%rdi)
1:
    add $24, %rsp
    ret
.size __vdso_time, .-__vdso_time
.section .note.GNU-stack,"",@progbits
