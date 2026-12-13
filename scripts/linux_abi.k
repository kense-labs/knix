import std;
import os;
import knix_core from "../src";
import knix_core.platform.linux_kernel;

fn begin(name: const u8[:]) {
    write_stdout(str(".p2align 4\n.globl ", name, "\n.type ", name, ", %function\n", name, ":\n"));
}

fn end(name: const u8[:]) {
    write_stdout(str(".size ", name, ", .-", name, "\n"));
}

fn emit<T>(name: const u8[:], directive: const u8[:], code: const T[:]) {
    begin(name);
    for unit in code { write_stdout(str(directive, " ", unit as u64, "\n")); }
    end(name);
}

fn emit_x86_64() {
    let machine: u8[6] = [0xb8, knix_linux_kernel::X86_64 as u8, 0, 0, 0, 0xc3]; // mov eax, 62; ret
    let buffer: u8[4] = [0x48, 0x89, 0xf8, 0xc3]; // mov rax, rdi; ret
    // Move the SysV arguments into Linux syscall registers and return the kernel result.
    let call: u8[25] = [
        0x89, 0xf8,                   // mov eax, edi
        0x48, 0x89, 0xf7,             // mov rdi, rsi
        0x48, 0x89, 0xd6,             // mov rsi, rdx
        0x48, 0x89, 0xca,             // mov rdx, rcx
        0x4d, 0x89, 0xc2,             // mov r10, r8
        0x4d, 0x89, 0xc8,             // mov r8, r9
        0x4c, 0x8b, 0x4c, 0x24, 0x08, // mov r9, [rsp + 8]
        0x0f, 0x05, 0xc3,             // syscall; ret
    ];
    let trap: u8[3] = [0xcc, 0x0f, 0x0b]; // int3; ud2
    let load64: u8[4] = [0x48, 0x8b, 0x07, 0xc3]; // mov rax, [rdi]; ret
    let store64: u8[4] = [0x48, 0x89, 0x37, 0xc3]; // mov [rdi], rsi; ret
    let copy_mem: u8[7] = [0x48, 0x89, 0xd1, 0xfc, 0xf3, 0xa4, 0xc3]; // mov rcx, rdx; cld; rep movsb; ret
    let noop_ret: u8[1] = [0xc3];
    emit("knix_linux_machine", ".byte", machine[..]);
    emit("knix_host_buffer_address", ".byte", buffer[..]);
    emit("knix_linux_syscall", ".byte", call[..]);
    write_stdout("#if defined(KNIX_BUILD_BOOTSTRAP) || defined(KNIX_LINUX_NATIVE_BUILD)\n");
    emit("knix_linux_load_u64", ".byte", load64[..]);
    emit("knix_linux_store_u64", ".byte", store64[..]);
    emit("knix_linux_copy_bytes", ".byte", copy_mem[..]);
    emit("knix_linux_flush_icache", ".byte", noop_ret[..]);
    write_stdout("#endif\n");
    write_stdout("#if defined(KNIX_BUILD_BOOTSTRAP)\n");
    emit("knix_worker_breakpoint", ".byte", trap[..]);
    write_stdout("#elif defined(KNIX_LINUX_NATIVE_BUILD)\n");
    begin("knix_linux_errno");
    write_stdout("subq $8, %rsp\ncall __errno_location@PLT\nmovl (%rax), %eax\naddq $8, %rsp\nret\n");
    end("knix_linux_errno");
    begin("knix_linux_noop_handler");
    write_stdout("ret\n");
    end("knix_linux_noop_handler");
    begin("knix_linux_sigreturn_stub");
    write_stdout("movl $15, %eax\nsyscall\n");
    end("knix_linux_sigreturn_stub");
    begin("knix_linux_alarm_handler_addr");
    write_stdout("leaq knix_linux_noop_handler(%rip), %rax\nret\n");
    end("knix_linux_alarm_handler_addr");
    begin("knix_linux_sigreturn_addr");
    write_stdout("leaq knix_linux_sigreturn_stub(%rip), %rax\nret\n");
    end("knix_linux_sigreturn_addr");
    write_stdout("#endif\n");
}

fn emit_aarch64() {
    let ret: u32 = 0xd65f03c0;
    let machine: u32[2] = [0x52800000 | ((knix_linux_kernel::AARCH64 as u32) << 5), ret]; // mov w0, 183; ret
    // The buffer pointer and return value share x0 in the C ABI.
    let buffer: u32[1] = [ret];
    let call: u32[9] = [
        0x2a0003e8, // mov w8, w0
        0xaa0103e0, // mov x0, x1
        0xaa0203e1, // mov x1, x2
        0xaa0303e2, // mov x2, x3
        0xaa0403e3, // mov x3, x4
        0xaa0503e4, // mov x4, x5
        0xaa0603e5, // mov x5, x6
        0xd4000001, ret, // svc #0; ret
    ];
    let trap: u32[2] = [0xd4200000, 0]; // brk #0; udf #0
    emit("knix_linux_machine", ".inst", machine[..]);
    emit("knix_host_buffer_address", ".inst", buffer[..]);
    emit("knix_linux_syscall", ".inst", call[..]);
    write_stdout("#if defined(KNIX_BUILD_BOOTSTRAP) || defined(KNIX_LINUX_NATIVE_BUILD)\n");
    begin("knix_linux_load_u64");
    write_stdout("ldr x0, [x0]\nret\n");
    end("knix_linux_load_u64");
    begin("knix_linux_store_u64");
    write_stdout("str x1, [x0]\nret\n");
    end("knix_linux_store_u64");
    begin("knix_linux_copy_bytes");
    write_stdout("cbz x2, 2f\n1:\nldrb w3, [x1], #1\nstrb w3, [x0], #1\nsubs x2, x2, #1\nb.ne 1b\n2:\nret\n");
    end("knix_linux_copy_bytes");
    begin("knix_linux_flush_icache");
    write_stdout("cbz x1, 3f\nadd x2, x0, x1\nbic x3, x0, #15\n1:\ndc cvau, x3\nadd x3, x3, #16\ncmp x3, x2\nb.lo 1b\ndsb ish\nbic x3, x0, #15\n2:\nic ivau, x3\nadd x3, x3, #16\ncmp x3, x2\nb.lo 2b\ndsb ish\nisb\n3:\nret\n");
    end("knix_linux_flush_icache");
    write_stdout("#endif\n");
    write_stdout("#if defined(KNIX_BUILD_BOOTSTRAP)\n");
    emit("knix_worker_breakpoint", ".inst", trap[..]);
    write_stdout("#elif defined(KNIX_LINUX_NATIVE_BUILD)\n");
    begin("knix_linux_errno");
    write_stdout("str x30, [sp, #-16]!\nbl __errno_location\nldr w0, [x0]\nldr x30, [sp], #16\nret\n");
    end("knix_linux_errno");
    begin("knix_linux_noop_handler");
    write_stdout("ret\n");
    end("knix_linux_noop_handler");
    begin("knix_linux_sigreturn_stub");
    write_stdout("mov x8, #139\nsvc #0\n");
    end("knix_linux_sigreturn_stub");
    begin("knix_linux_alarm_handler_addr");
    write_stdout("adr x0, knix_linux_noop_handler\nret\n");
    end("knix_linux_alarm_handler_addr");
    begin("knix_linux_sigreturn_addr");
    write_stdout("adr x0, knix_linux_sigreturn_stub\nret\n");
    end("knix_linux_sigreturn_addr");
    write_stdout("#endif\n");
}

fn main() {
    write_stdout(".text\n#if defined(__x86_64__)\n");
    emit_x86_64();
    write_stdout("#elif defined(__aarch64__)\n");
    // Keep the assembler's temporary object name out of the ELF symbol table.
    write_stdout(".file \"linux_abi.S\"\n");
    emit_aarch64();
    write_stdout("#else\n#error Knix Linux requires AArch64 or x86-64\n#endif\n.section .note.GNU-stack,\"\",%progbits\n");
}
