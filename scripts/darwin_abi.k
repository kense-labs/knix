import std;
import os;

fn emit(name: const u8[:], instructions: const u8[:]) {
    write_stdout(str(".p2align 4\n.globl _", name, "\n_", name, ":\n", instructions, "\n"));
}

fn emit_arm64_runtime() {
    write_stdout(".zerofill __DATA,__bss,_knix_darwin_host_ctx,192,4\n.text\n");
    let direct_syms = [
        "mmap", "mprotect", "munmap", "mincore", "sys_icache_invalidate",
        "sigaction", "sigaltstack", "sandbox_init", "sandbox_free_error", "realpath",
        "close", "read", "write", "pwrite", "lseek", "fstatat", "ftruncate",
        "unlinkat", "mkdirat", "renameat", "symlinkat", "linkat", "readlinkat",
        "fchmod", "fchmodat", "fsync", "flock", "dup", "dup2", "pipe",
        "fdopendir", "readdir", "closedir",
        "tcgetattr", "tcsetattr", "tcgetpgrp", "tcsetpgrp", "getsid", "getpgrp", "setpgid", "sigprocmask",
        "fork", "waitpid", "kill", "getpid", "getppid", "geteuid", "alarm", "clock_gettime", "nanosleep", "getentropy", "sysctlbyname",
        "inet_pton", "socket", "socketpair", "bind", "listen", "accept", "connect",
        "getsockname", "getpeername", "send", "recv", "sendto", "recvfrom", "shutdown",
        "setsockopt", "getsockopt", "poll"
    ];
    for sym in direct_syms {
        emit(str("knix_darwin_", sym), str("b _", sym));
    }
    emit("knix_darwin_task_audit", """
    mov x2, x0
    mov x3, x1
    adrp x8, _mach_task_self_@GOTPAGE
    ldr x8, [x8, _mach_task_self_@GOTPAGEOFF]
    ldr w0, [x8]
    mov w1, #15
    b _task_info
    """);
    // Darwin msghdr at sp, iovec at sp+48. No guest address or raw guest
    // descriptor is ever handed to sendmsg/recvmsg.
    emit("knix_darwin_unix_msg", """
    sub sp, sp, #96
    stp x29, x30, [sp, #80]
    str x4, [sp, #64]
    stp x1, x2, [sp, #48]
    stp xzr, xzr, [sp]
    add x8, sp, #48
    mov x9, #1
    stp x8, x9, [sp, #16]
    add x8, x4, #8
    ldr w9, [x4]
    stp x8, x9, [sp, #32]
    mov x1, sp
    mov w2, w3
    cbz w5, 1f
    bl _sendmsg
    b 2f
    1:
    bl _recvmsg
    ldr x4, [sp, #64]
    ldr x8, [sp, #40]
    str x8, [x4]
    2:
    ldp x29, x30, [sp, #80]
    add sp, sp, #96
    ret
    """);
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

    emit("knix_darwin_fcntl_buffer", "    b _knix_darwin_fcntl_arg");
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
    emit("knix_darwin_copyin_write", "b _write");
    emit("knix_darwin_copyout_read", "b _read");
    emit("knix_darwin_segment_address", "ret");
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
    //   816..887: virtual x18 context
    //   888..3983: program and 128 DSO site maps (table, count, RX slots)
    //   3984..22463: program, interpreter and 128 DSO tails, heads and mixed pages
    //   22464..22479: segment vector pointer and count (48-byte records)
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
    // Branch helpers and trap slots share one virtual x18. Only retain
    // its value in the guest cell while this thread is executing.
    ldr x10, [x16, #816]
    cbz x10, 1f
    ldr x11, [x16, #840]
    str x11, [x10]
    ldr x11, [x16, #264]
    str x11, [x10, #8]
    1:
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

    ldr x10, [x16, #816]
    cbz x10, 1f
    ldr x11, [x10]
    str x11, [x16, #840]
    1:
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

    // For large images only: match an exact registered source PC. The helper
    // uses a scratch GPR in the saved signal context, never the guest stack.
    movz w13, #0x6c00
    movk w13, #0xd429, lsl #16
    cmp w12, w13
    b.eq L_wide_start
    add w13, w13, #32
    cmp w12, w13
    b.eq L_wide_leave
    add w13, w13, #32
    cmp w12, w13
    b.eq L_wide_taken
    b L_normal_brk
    L_wide_start:
    add x16, x10, #816
    ldr x13, [x16, #40]
    cbnz x13, L_check_brk_svc
    add x7, x16, #72
    mov x5, #24
    mov x6, #129
    L_wide_map:
    ldp x12, x14, [x7]
    cbz x14, L_wide_next
    ldr x8, [x12]
    cmp x11, x8
    b.lo L_wide_next
    add x8, x12, x14, lsl #4
    ldur x8, [x8, #-16]
    cmp x11, x8
    b.hi L_wide_next
    mov x13, #0
    L_wide_search:
    cmp x13, x14
    b.hs L_wide_next
    add x15, x13, x14
    lsr x15, x15, #1
    add x17, x12, x15, lsl #4
    ldr x8, [x17]
    cmp x8, x11
    b.eq L_wide_match
    b.hi L_wide_high
    add x13, x15, #1
    b L_wide_search
    L_wide_high:
    mov x14, x15
    b L_wide_search
    L_wide_match:
    ldr w13, [x17, #8]
    cmp x13, #32
    b.eq L_wide_indirect
    cmp x13, #33
    b.ne L_wide_operand
    // BLR writes the original Linux return PC into the saved LR.
    add x14, x11, #4
    str x14, [x9, #256]
    L_wide_indirect:
    ldr x8, [x16]
    add x6, x16, #24
    cmp x8, #0
    csel x8, x6, x8, eq
    ldr x8, [x8]
    str x8, [x9, #272]
    ret
    L_wide_operand:
    cmp x13, #9
    b.lo L_wide_fail
    cmp x13, #13
    b.hi L_wide_fail
    str x13, [x16, #64]
    ldrsw x14, [x17, #12]
    add x14, x11, x14
    add x11, x11, #4
    stp x11, x14, [x16, #48]
    add x17, x9, #16
    ldr x8, [x17, x13, lsl #3]
    str x8, [x16, #32]
    ldr x8, [x16]
    add x6, x16, #24
    cmp x8, #0
    csel x8, x6, x8, eq
    ldr x8, [x8]
    str x8, [x17, x13, lsl #3]
    ldr x11, [x7, #16]
    add x11, x11, x15, lsl #5
    str x11, [x16, #40]
    str x11, [x9, #272]
    ret
    L_wide_next:
    add x7, x7, x5
    subs x6, x6, #1
    b.ne L_wide_map
    // Process-owned page maps follow the fixed ELF maps. The vector
    // only changes while the guest is stopped in the syscall dispatcher.
    cmp x5, #24
    b.ne L_wide_fail
    ldr x6, [x10, #22472]
    cbz x6, L_wide_fail
    ldr x7, [x10, #22464]
    mov x5, #48
    b L_wide_map
    L_wide_fail:
    ldr w12, [x11]
    b L_check_brk_svc
    L_wide_leave:
    mov x14, #16
    ldr x15, [x10, #864]
    b L_wide_return
    L_wide_taken:
    mov x14, #20
    ldr x15, [x10, #872]
    L_wide_return:
    add x16, x10, #816
    ldr x13, [x16, #40]
    cbz x13, L_check_brk_svc
    add x13, x13, x14
    cmp x11, x13
    b.ne L_check_brk_svc
    ldr x13, [x16, #64]
    add x17, x9, #16
    ldr x8, [x17, x13, lsl #3]
    ldr x6, [x16]
    add x7, x16, #24
    cmp x6, #0
    csel x6, x7, x6, eq
    str x8, [x6]
    ldr x8, [x16, #32]
    str x8, [x17, x13, lsl #3]
    str xzr, [x16, #40]
    str x15, [x9, #272]
    ret
    L_normal_brk:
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
    ldr x13, [x10, #816]
    cbz x13, L_tpidr_advance
    str x14, [x13, #8]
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
    // A fetch on the read-only final page of a mixed ELF segment
    // resumes in the validated copy. Preserve all guest registers,
    // including x17, by updating only the interrupted PC.
    cmp w0, #10
    b.lo L_fault_normal
    cmp w0, #11
    b.hi L_fault_normal
    ldr x12, [x1, #24]
    cmp x12, x11
    b.ne L_fault_normal
    add x12, x10, #3984
    mov x15, #770
    L_check_tail:
    ldp x13, x14, [x12]
    cmp x11, x13
    b.lo L_next_tail
    cmp x11, x14
    b.lo L_tail_redirect
    L_next_tail:
    add x12, x12, #24
    subs x15, x15, #1
    b.ne L_check_tail
    b L_fault_normal
    L_tail_redirect:
    ldr x14, [x12, #16]
    sub x11, x11, x13
    add x11, x11, x14
    str x11, [x9, #272]
    ret
    L_fault_normal:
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
    emit("knix_darwin_fstatfs", "jmp _fstatfs$INODE64");
    emit("knix_darwin_clock_getres", "jmp _clock_getres");
    emit("knix_darwin_pread", "jmp _pread");
    emit("knix_darwin_errno", "subq $8, %rsp\ncallq ___error\nmovl (%rax), %eax\naddq $8, %rsp\nretq");
    let intel_syms = [
        "mmap", "mprotect", "munmap", "clock_gettime", "nanosleep", "getentropy", "getpid", "getppid", "getsid", "tcgetpgrp",
        "sandbox_init", "sandbox_free_error", "realpath", "fork", "waitpid", "setitimer", "write", "read", "pwrite", "lseek",
        "close", "ftruncate", "fchmod", "fsync", "mkdirat", "unlinkat", "renameat",
        "readlinkat", "dup", "closedir", "poll", "flock", "linkat", "pipe", "setpgid", "kill",
        "socket", "socketpair", "connect", "bind", "listen", "accept", "getsockname", "getpeername",
        "send", "recv", "sendto", "recvfrom", "shutdown", "setsockopt", "getsockopt"
    ];
    for sym in intel_syms { emit(str("knix_darwin_", sym), str("jmp _", sym)); }
    emit("knix_darwin_geteuid", "jmp _geteuid");
    emit("knix_darwin_fstatat", "jmp _fstatat$INODE64");
    emit("knix_darwin_fstat_full", "jmp _fstat$INODE64");
    emit("knix_darwin_fdopendir", "jmp _fdopendir$INODE64");
    emit("knix_darwin_readdir", "jmp _readdir$INODE64");
    emit("knix_darwin_openat", "xorl %eax, %eax\njmp _openat");
    emit("knix_darwin_self_port", "movq _mach_task_self_@GOTPCREL(%rip), %rax\nmovl (%rax), %eax\nretq");
    emit("knix_darwin_remap", "jmp _mach_vm_remap");
    emit("knix_darwin_pipe_bytes", "xorl %eax, %eax\njmp _ioctl");
    emit("knix_darwin_wait_child", "jmp _wait4");
    emit("knix_darwin_child_event", "jmp _waitid");
    // Darwin msghdr at rsp, iovec at rsp+48, caller control at rsp+64.
    emit("knix_darwin_unix_msg", """
    subq $72, %rsp
    movq %r8, 64(%rsp)
    movq %rsi, 48(%rsp)
    movq %rdx, 56(%rsp)
    movq $0, (%rsp)
    movq $0, 8(%rsp)
    leaq 48(%rsp), %rax
    movq %rax, 16(%rsp)
    movq $1, 24(%rsp)
    xorl %eax, %eax
    cmpl $0, (%r8)
    je 3f
    leaq 8(%r8), %rax
    3:
    movq %rax, 32(%rsp)
    movl (%r8), %eax
    movq %rax, 40(%rsp)
    movq %rsp, %rsi
    movl %ecx, %edx
    testl %r9d, %r9d
    jz 1f
    callq _sendmsg
    jmp 2f
    1:
    callq _recvmsg
    movq 64(%rsp), %r8
    movq 40(%rsp), %rcx
    movq %rcx, (%r8)
    2:
    addq $72, %rsp
    retq
    """);
    emit("knix_darwin_compare_exchange", "movq %rsi, %rax\nlock cmpxchgq %rdx, (%rdi)\nretq");
    emit("knix_darwin_load_word", "movq (%rdi), %rax\nretq");
    emit("knix_darwin_adjust_quota", "movq %rsi, %rax\nlock xaddq %rax, (%rdi)\nretq");
    emit("knix_darwin_fcntl_arg", "xorl %eax, %eax\njmp _fcntl");
    emit("knix_darwin_fcntl_lock", "xorl %eax, %eax\njmp _fcntl");
    emit("knix_darwin_fcntl_buffer", "xorl %eax, %eax\njmp _fcntl");
    emit("knix_darwin_zero_mem", "movq %rsi, %rdx\nxorl %esi, %esi\njmp _memset");
    emit("knix_darwin_write_mem", "jmp _memcpy");
    emit("knix_darwin_read_mem", "jmp _memcpy");
    emit("knix_darwin_fast_exit", "jmp __exit");
    write_stdout("#else\n#error Knix macOS inspection requires arm64 or x86-64\n#endif\n");
}
