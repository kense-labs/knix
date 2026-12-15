import std;
import os;

fn emit(name: const u8[:], instructions: const u8[:]) {
    write_stdout(str(".p2align 4\n.globl _", name, "\n_", name, ":\n", instructions, "\n"));
}

fn emit_arm64_runtime() {
    write_stdout(".zerofill __DATA,__bss,_knix_darwin_host_ctx,192,4\n.text\n");
    let direct_syms = [
        "mmap", "mprotect", "munmap", "sys_icache_invalidate",
        "sigaction", "sigaltstack", "sandbox_init", "sandbox_free_error", "realpath",
        "close", "read", "write", "pwrite", "lseek", "fstatat", "ftruncate",
        "unlinkat", "mkdirat", "renameat", "symlinkat", "linkat", "readlinkat",
        "fchmod", "fchmodat", "fsync", "flock", "dup", "dup2", "pipe",
        "fdopendir", "readdir", "closedir",
        "fork", "waitpid", "kill", "getpid", "alarm", "clock_gettime", "nanosleep", "getentropy",
        "socket", "socketpair", "bind", "listen", "accept", "connect",
        "getsockname", "getpeername", "sendto", "recvfrom", "shutdown",
        "setsockopt", "getsockopt", "poll"
    ];
    for sym in direct_syms {
        emit(str("knix_darwin_", sym), str("b _", sym));
    }
    // Variadic libSystem wrappers (Apple ARM64 ABI passes variadic args on the stack).
    emit("knix_darwin_fast_exit", "b __exit");
    emit("knix_darwin_fstat_full", "b _fstat");
    emit("knix_darwin_openat", """
    sub sp, sp, #32
    stp x29, x30, [sp, #16]
    str w3, [sp, #0]
    bl _openat
    ldp x29, x30, [sp, #16]
    add sp, sp, #32
    ret
    """);

    emit("knix_darwin_fcntl_lock", "b _knix_darwin_fcntl_arg");
    emit("knix_darwin_fcntl_arg", """
    sub sp, sp, #32
    stp x29, x30, [sp, #16]
    str x2, [sp, #0]
    bl _fcntl
    ldp x29, x30, [sp, #16]
    add sp, sp, #32
    ret
    """);

    emit("knix_darwin_ioctl_arg", """
    sub sp, sp, #32
    stp x29, x30, [sp, #16]
    str x2, [sp, #0]
    bl _ioctl
    ldp x29, x30, [sp, #16]
    add sp, sp, #32
    ret
    """);

    // Raw guest-address memory helpers (dst_buf, guest_addr, len).
    emit("knix_darwin_read_mem", "b _memcpy");
    emit("knix_darwin_write_mem", "b _memcpy");
    emit("knix_darwin_zero_mem", """
    mov x2, x1
    mov w1, #0
    b _memset
    """);

    emit("knix_darwin_get_tpidr", """
    mrs x0, tpidr_el0
    ret
    """);

    emit("knix_darwin_set_tpidr", """
    msr tpidr_el0, x0
    ret
    """);

    emit("knix_darwin_fast_syscall_addr", """
    adrp x0, _knix_darwin_fast_syscall@PAGE
    add x0, x0, _knix_darwin_fast_syscall@PAGEOFF
    ret
    """);

    emit("knix_darwin_sigtrap_handler_addr", """
    adrp x0, _knix_darwin_sigtrap_handler@PAGE
    add x0, x0, _knix_darwin_sigtrap_handler@PAGEOFF
    ret
    """);

    emit("knix_darwin_fault_handler_addr", """
    adrp x0, _knix_darwin_fault_handler@PAGE
    add x0, x0, _knix_darwin_fault_handler@PAGEOFF
    ret
    """);

    // i64 knix_darwin_resume(DarwinRegs *regs)
    // DarwinRegs layout:
    //   0..247:   x0..x30 (31 x u64)
    //   248:      sp
    //   256:      pc
    //   264:      tpidr
    //   272:      nzcv
    //   280:      trap_kind
    //   288:      fault_addr
    //   296:      pad
    //   304..815: q0..q31 (32 x 16B)
    emit("knix_darwin_resume", """
    adrp x9, _knix_darwin_host_ctx@PAGE
    add x9, x9, _knix_darwin_host_ctx@PAGEOFF
    stp x19, x20, [x9, #0]
    stp x21, x22, [x9, #16]
    stp x23, x24, [x9, #32]
    stp x25, x26, [x9, #48]
    stp x27, x28, [x9, #64]
    stp x29, x30, [x9, #80]
    stp d8, d9, [x9, #96]
    stp d10, d11, [x9, #112]
    stp d12, d13, [x9, #128]
    stp d14, d15, [x9, #144]
    mov x10, sp
    str x10, [x9, #160]
    str x0, [x9, #176]

    mov x16, x0
    add x10, x16, #304
    ldp q0, q1, [x10, #0]
    ldp q2, q3, [x10, #32]
    ldp q4, q5, [x10, #64]
    ldp q6, q7, [x10, #96]
    ldp q8, q9, [x10, #128]
    ldp q10, q11, [x10, #160]
    ldp q12, q13, [x10, #192]
    ldp q14, q15, [x10, #224]
    ldp q16, q17, [x10, #256]
    ldp q18, q19, [x10, #288]
    ldp q20, q21, [x10, #320]
    ldp q22, q23, [x10, #352]
    ldp q24, q25, [x10, #384]
    ldp q26, q27, [x10, #416]
    ldp q28, q29, [x10, #448]
    ldp q30, q31, [x10, #480]

    ldr x10, [x16, #272]
    msr nzcv, x10
    ldr x10, [x16, #248]
    mov sp, x10
    ldr x17, [x16, #256]

    ldp x0, x1, [x16, #0]
    ldp x2, x3, [x16, #16]
    ldp x4, x5, [x16, #32]
    ldp x6, x7, [x16, #48]
    ldp x8, x9, [x16, #64]
    ldp x10, x11, [x16, #80]
    ldp x12, x13, [x16, #96]
    ldp x14, x15, [x16, #112]
    ldp x18, x19, [x16, #144]
    ldp x20, x21, [x16, #160]
    ldp x22, x23, [x16, #176]
    ldp x24, x25, [x16, #192]
    ldp x26, x27, [x16, #208]
    ldp x28, x29, [x16, #224]
    ldr x30, [x16, #240]
    ldr x16, [x16, #128]
    br x17
    """);

    // Fast syscall trampoline reached via `B stub` for `svc #0; ret` (~15 ns!).
    emit("knix_darwin_fast_syscall", """
    adrp x16, _knix_darwin_host_ctx@PAGE
    add x16, x16, _knix_darwin_host_ctx@PAGEOFF
    ldr x16, [x16, #176]
    str x30, [x16, #256]
    mov x17, #1
    str x17, [x16, #280]
    b _knix_darwin_trap_return
    """);

    // Common guest-state save & return to host K dispatch loop (entered with x16 = regs).
    emit("knix_darwin_trap_return", """
    stp x0, x1, [x16, #0]
    stp x2, x3, [x16, #16]
    stp x4, x5, [x16, #32]
    stp x6, x7, [x16, #48]
    stp x8, x9, [x16, #64]
    stp x10, x11, [x16, #80]
    stp x12, x13, [x16, #96]
    stp x14, x15, [x16, #112]
    stp x18, x19, [x16, #144]
    stp x20, x21, [x16, #160]
    stp x22, x23, [x16, #176]
    stp x24, x25, [x16, #192]
    stp x26, x27, [x16, #208]
    stp x28, x29, [x16, #224]
    str x30, [x16, #240]

    mov x10, sp
    str x10, [x16, #248]
    mrs x10, nzcv
    str x10, [x16, #272]

    add x10, x16, #304
    stp q0, q1, [x10, #0]
    stp q2, q3, [x10, #32]
    stp q4, q5, [x10, #64]
    stp q6, q7, [x10, #96]
    stp q8, q9, [x10, #128]
    stp q10, q11, [x10, #160]
    stp q12, q13, [x10, #192]
    stp q14, q15, [x10, #224]
    stp q16, q17, [x10, #256]
    stp q18, q19, [x10, #288]
    stp q20, q21, [x10, #320]
    stp q22, q23, [x10, #352]
    stp q24, q25, [x10, #384]
    stp q26, q27, [x10, #416]
    stp q28, q29, [x10, #448]
    stp q30, q31, [x10, #480]

    ldr x0, [x16, #280]
    adrp x9, _knix_darwin_host_ctx@PAGE
    add x9, x9, _knix_darwin_host_ctx@PAGEOFF
    ldr x10, [x9, #160]
    mov sp, x10
    ldp d8, d9, [x9, #96]
    ldp d10, d11, [x9, #112]
    ldp d12, d13, [x9, #128]
    ldp d14, d15, [x9, #144]
    ldp x19, x20, [x9, #0]
    ldp x21, x22, [x9, #16]
    ldp x23, x24, [x9, #32]
    ldp x25, x26, [x9, #48]
    ldp x27, x28, [x9, #64]
    ldp x29, x30, [x9, #80]
    ret
    """);

    // SIGTRAP handler (SA_SIGINFO): x0=sig, x1=siginfo, x2=ucontext
    // Handles:
    //   0xd4296000: brk #0x4b00 -> Linux syscall trap
    //   0xd4296400 | (rt << 5): mrs Xt, tpidr_el0 (emulated in-handler, immune to XNU preemption!)
    //   0xd4296800 | (rt << 5): msr tpidr_el0, Xt (emulated in-handler, immune to XNU preemption!)
    emit("knix_darwin_sigtrap_handler", """
    ldr x9, [x2, #48]
    ldr x11, [x9, #272]
    ldr w12, [x11]
    adrp x14, _knix_darwin_host_ctx@PAGE
    add x14, x14, _knix_darwin_host_ctx@PAGEOFF
    ldr x10, [x14, #176]
    cbz x10, L_sigtrap_done

    // Check MRS Xt, TPIDR_EL0: (w12 & 0xfffffc1f) == 0xd4296400
    and w13, w12, #0xfffffc1f
    movz w14, #0x6400
    movk w14, #0xd429, lsl #16
    cmp w13, w14
    b.ne L_check_msr_tpidr
    ubfx x15, x12, #5, #5
    cmp x15, #31
    b.eq L_tpidr_advance
    ldr x14, [x10, #264]
    add x13, x9, #16
    str x14, [x13, x15, lsl #3]
    b L_tpidr_advance

    L_check_msr_tpidr:
    movz w14, #0x6800
    movk w14, #0xd429, lsl #16
    cmp w13, w14
    b.ne L_check_brk_svc
    ubfx x15, x12, #5, #5
    mov x14, #0
    cmp x15, #31
    b.eq L_store_tpidr
    add x13, x9, #16
    ldr x14, [x13, x15, lsl #3]
    L_store_tpidr:
    str x14, [x10, #264]
    L_tpidr_advance:
    add x11, x11, #4
    str x11, [x9, #272]
    ret

    L_check_brk_svc:
    movz w13, #0x6000
    movk w13, #0xd429, lsl #16
    ldr x15, [x9, #144]
    str x15, [x10, #128]
    ldr x15, [x9, #152]
    str x15, [x10, #136]
    cmp w12, w13
    b.ne L_sigtrap_other
    add x11, x11, #4
    str x11, [x10, #256]
    mov x15, #1
    str x15, [x10, #280]
    b L_sigtrap_redirect
    L_sigtrap_other:
        str x11, [x10, #256]
        str x11, [x10, #288]
        mov x15, #5
        str x15, [x10, #280]
    L_sigtrap_redirect:
        str x10, [x9, #144]
        adrp x15, _knix_darwin_trap_return@PAGE
        add x15, x15, _knix_darwin_trap_return@PAGEOFF
        str x15, [x9, #272]
    L_sigtrap_done:
        ret
    """);

    // Synchronous fault handler (SIGSEGV=11, SIGBUS=10, SIGILL=4, SIGFPE=8).
    emit("knix_darwin_fault_handler", """
    ldr x9, [x2, #48]
    adrp x14, _knix_darwin_host_ctx@PAGE
    add x14, x14, _knix_darwin_host_ctx@PAGEOFF
    ldr x10, [x14, #176]
    cbz x10, L_fault_done
    ldr x11, [x9, #272]
    str x11, [x10, #256]
    ldr x15, [x9, #144]
    str x15, [x10, #128]
    ldr x15, [x9, #152]
    str x15, [x10, #136]
    ldr x15, [x1, #24]
    str x15, [x10, #288]
    add x15, x0, #100
    str x15, [x10, #280]
    str x10, [x9, #144]
    adrp x15, _knix_darwin_trap_return@PAGE
    add x15, x15, _knix_darwin_trap_return@PAGEOFF
    str x15, [x9, #272]
    L_fault_done:
        ret
    """);
}

fn main() {
    write_stdout(".text\n#if defined(__arm64__)\n");
    emit("knix_darwin_open", "b _open");
    emit("knix_darwin_fstat", "b _fstat");
    emit("knix_darwin_pread", "b _pread");
    emit("knix_darwin_errno", "str x30, [sp, #-16]!\nbl ___error\nldr w0, [x0]\nldr x30, [sp], #16\nret");
    emit_arm64_runtime();
    write_stdout("#elif defined(__x86_64__)\n");
    // open is variadic and takes no vector arguments in this call.
    emit("knix_darwin_open", "xorl %eax, %eax\njmp _open");
    emit("knix_darwin_fstat", "jmp _fstat$INODE64");
    emit("knix_darwin_pread", "jmp _pread");
    emit("knix_darwin_errno", "subq $8, %rsp\ncallq ___error\nmovl (%rax), %eax\naddq $8, %rsp\nretq");
    write_stdout("#else\n#error Knix macOS inspection requires arm64 or x86-64\n#endif\n");
}
