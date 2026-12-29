import std;
import os;
import knix_core;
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
    // Runtime CPUID check for x86-64 SHA-NI + SSSE3 + SSE4.1 (preserves callee-saved rbx).
    begin("knix_arm64_has_sha2");
    write_stdout("pushq %rbx\nxorl %eax, %eax\ncpuid\ncmpl $7, %eax\njb 1f\nmovl $1, %eax\ncpuid\nandl $0x00080200, %ecx\ncmpl $0x00080200, %ecx\njne 1f\nmovl $7, %eax\nxorl %ecx, %ecx\ncpuid\nshrl $29, %ebx\nandl $1, %ebx\nmovl %ebx, %eax\npopq %rbx\nret\n1:\nxorl %eax, %eax\npopq %rbx\nret\n");
    end("knix_arm64_has_sha2");
    // Hardware x86-64 SHA-NI multi-block compression (FIPS 180-4, caller-saved xmm0..xmm10).
    begin("knix_arm64_sha256_blocks");
    write_stdout("testq %rdx, %rdx\njz 9f\nleaq knix_x64_sha256_k(%rip), %rcx\nmovdqa knix_x64_sha256_shuf(%rip), %xmm10\nmovdqu (%rdi), %xmm1\nmovdqu 16(%rdi), %xmm2\npshufd $0xb1, %xmm1, %xmm1\npshufd $0x1b, %xmm2, %xmm2\nmovdqa %xmm1, %xmm3\npalignr $8, %xmm2, %xmm1\npblendw $0xf0, %xmm3, %xmm2\n1:\nmovdqa %xmm1, %xmm8\nmovdqa %xmm2, %xmm9\nmovdqu (%rsi), %xmm4\npshufb %xmm10, %xmm4\nmovdqu 16(%rsi), %xmm5\npshufb %xmm10, %xmm5\nmovdqu 32(%rsi), %xmm6\npshufb %xmm10, %xmm6\nmovdqu 48(%rsi), %xmm7\npshufb %xmm10, %xmm7\naddq $64, %rsi\n");
    let xm_regs: const u8[:][4] = ["%xmm4", "%xmm5", "%xmm6", "%xmm7"];
    for grp in 16 {
        let m0 = xm_regs[grp & 3];
        let m1 = xm_regs[(grp + 1) & 3];
        let m2 = xm_regs[(grp + 2) & 3];
        let m3 = xm_regs[(grp + 3) & 3];
        write_stdout(str("movdqa ", m0, ", %xmm0\npaddd ", grp * 16, "(%rcx), %xmm0\nsha256rnds2 %xmm0, %xmm1, %xmm2\npshufd $0x0e, %xmm0, %xmm0\nsha256rnds2 %xmm0, %xmm2, %xmm1\n"));
        if grp < 12 {
            write_stdout(str("sha256msg1 ", m1, ", ", m0, "\nmovdqa ", m3, ", %xmm3\npalignr $4, ", m2, ", %xmm3\npaddd %xmm3, ", m0, "\nsha256msg2 ", m3, ", ", m0, "\n"));
        }
    }
    write_stdout("paddd %xmm8, %xmm1\npaddd %xmm9, %xmm2\ndecq %rdx\njnz 1b\npshufd $0x1b, %xmm1, %xmm1\npshufd $0xb1, %xmm2, %xmm2\nmovdqa %xmm1, %xmm3\npblendw $0xf0, %xmm2, %xmm1\npalignr $8, %xmm3, %xmm2\nmovdqu %xmm1, (%rdi)\nmovdqu %xmm2, 16(%rdi)\n9:\nret\n");
    end("knix_arm64_sha256_blocks");
    write_stdout(".section .rodata\n.p2align 4\nknix_x64_sha256_shuf:\n.byte 3,2,1,0,7,6,5,4,11,10,9,8,15,14,13,12\n.p2align 4\nknix_x64_sha256_k:\n");
    let xk_tbl: u32[64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    for kv in xk_tbl { write_stdout(str(".long ", kv as u64, "\n")); }
    write_stdout(".text\n");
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
    write_stdout("cmp x2, #16\nb.lo 2f\n1:\nldp x3, x4, [x1], #16\nstp x3, x4, [x0], #16\nsub x2, x2, #16\ncmp x2, #16\nb.hs 1b\n2:\ncbz x2, 4f\n3:\nldrb w3, [x1], #1\nstrb w3, [x0], #1\nsubs x2, x2, #1\nb.ne 3b\n4:\nret\n");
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
    begin("knix_arm64_has_sha2");
    write_stdout("str x30, [sp, #-16]!\nmov x0, #16\nbl getauxval\nubfx x0, x0, #6, #1\nldr x30, [sp], #16\nret\n");
    end("knix_arm64_has_sha2");
    // Hardware ARMv8 Crypto SHA-256 multi-block compression (FIPS 180-4, caller-saved v0..v7, v16..v19).
    write_stdout(".arch armv8-a+crypto\n");
    begin("knix_arm64_sha256_blocks");
    write_stdout("cbz x2, 9f\nadrp x3, knix_sha256_k\nadd x3, x3, :lo12:knix_sha256_k\nld1 {v0.4s, v1.4s}, [x0]\n1:\nld1 {v16.16b, v17.16b, v18.16b, v19.16b}, [x1], #64\nrev32 v16.16b, v16.16b\nrev32 v17.16b, v17.16b\nrev32 v18.16b, v18.16b\nrev32 v19.16b, v19.16b\nmov v2.16b, v0.16b\nmov v3.16b, v1.16b\nmov x4, x3\n");
    let m_regs: const u8[:][4] = ["v16", "v17", "v18", "v19"];
    for grp in 16 {
        let m0 = m_regs[grp & 3];
        let m1 = m_regs[(grp + 1) & 3];
        let m2 = m_regs[(grp + 2) & 3];
        let m3 = m_regs[(grp + 3) & 3];
        write_stdout(str("ld1 {v4.4s}, [x4], #16\nadd v5.4s, ", m0, ".4s, v4.4s\nmov v6.16b, v0.16b\nsha256h q0, q1, v5.4s\nsha256h2 q1, q6, v5.4s\n"));
        if grp < 12 {
            write_stdout(str("sha256su0 ", m0, ".4s, ", m1, ".4s\nsha256su1 ", m0, ".4s, ", m2, ".4s, ", m3, ".4s\n"));
        }
    }
    write_stdout("add v0.4s, v0.4s, v2.4s\nadd v1.4s, v1.4s, v3.4s\nsubs x2, x2, #1\nb.ne 1b\nst1 {v0.4s, v1.4s}, [x0]\n9:\nret\n");
    end("knix_arm64_sha256_blocks");
    write_stdout(".section .rodata\n.p2align 4\nknix_sha256_k:\n");
    let k_tbl: u32[64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    for kv in k_tbl { write_stdout(str(".word ", kv as u64, "\n")); }
    write_stdout(".text\n#endif\n");
}

fn main() {
    // Both architectures emit local symbols. Give the assembler a stable
    // source name so the linker never records a temporary object filename.
    write_stdout(".file \"linux_abi.S\"\n");
    write_stdout(".text\n#if defined(__x86_64__)\n");
    emit_x86_64();
    write_stdout("#elif defined(__aarch64__)\n");
    emit_aarch64();
    write_stdout("#else\n#error Knix Linux requires AArch64 or x86-64\n#endif\n.section .note.GNU-stack,\"\",%progbits\n");
}
