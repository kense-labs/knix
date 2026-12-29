// Application Layer: 100% Pure-K Userspace x86_64 -> ARM64 Linux ELF64 Translator & Runtime (`kx86`).
// Executes real static Linux x86_64 ELF64 binaries (ET_EXEC & ET_DYN/PIE, musl/C/Rust/Zig) on Apple Silicon
// macOS AND inside Pure-K `kvmm --tso` Linux ARM64 guests via `binfmt_misc` — ZERO QEMU, ZERO RosettaLinux.
// Instruction prefix/ModRM/SIB/ELF/stack invariants backed by SMT-verified `x86_64_decode_ctx`.

import std;
import os;
import domain.execution.x86_64_decode_ctx;
import shim.x86_64.user_mode;
import shim.linux_x86_64.syscall;

namespace knix_kx86;

const GUEST_MEM_BYTES: u64 = 33554432;      // 32 MiB contiguous guest virtual arena
const GUEST_LOAD_BASE: u64 = 0x00400000;    // 4 MiB base for PIE / ET_EXEC
const GUEST_STACK_TOP: u64 = 0x01FF0000;    // 16-byte aligned stack near top of 32 MiB arena
const GUEST_BRK_DEFAULT: u64 = 0x01000000;  // 16 MiB heap brk start
const GUEST_MMAP_BASE: u64 = 0x01400000;    // 20 MiB mmap bump region
const MAX_INSN_BUDGET: u64 = 50000000;      // Fail-closed step budget

const REG_RAX: i64 = 0;
const REG_RCX: i64 = 1;
const REG_RDX: i64 = 2;
const REG_RBX: i64 = 3;
const REG_RSP: i64 = 4;
const REG_RBP: i64 = 5;
const REG_RSI: i64 = 6;
const REG_RDI: i64 = 7;

root struct Kx86Vm {
    regs: u64[16] = [0; 16],
    xmm_lo: u64[16] = [0; 16],
    xmm_hi: u64[16] = [0; 16],
    rip: u64 = 0,
    rflags: u64 = 0x202,
    fs_base: u64 = 0,
    df: bool = false,
    brk_cur: u64 = GUEST_BRK_DEFAULT,
    mmap_cur: u64 = GUEST_MMAP_BASE,
    exited: bool = false,
    exit_code: i32 = 0,
    insns_executed: u64 = 0,
    syscalls_executed: u64 = 0,
    fds_open: bool[32] = [false; 32],
    fd_is_mem: bool[32] = [false; 32],
    fd_pos: i64[32] = [0; 32],
    fd_paths: u8[..255][32] = [""; 32],
    mem: u8[>..] = [],
    stdout_cap: u8[>..] = [],
    stderr_cap: u8[>..] = [],
    capture_io: bool = false,
}

fn le16(b: const u8[:], off: i64) -> u16 {
    return (b[off] as u16) | ((b[off + 1] as u16) << 8);
}

fn le32(b: const u8[:], off: i64) -> u32 {
    return (b[off] as u32) | ((b[off + 1] as u32) << 8) |
           ((b[off + 2] as u32) << 16) | ((b[off + 3] as u32) << 24);
}

fn le64(b: const u8[:], off: i64) -> u64 {
    return (le32(b, off) as u64) | ((le32(b, off + 4) as u64) << 32);
}

fn mem_ok(vm: const Kx86Vm&, addr: u64, n: u64) -> bool {
    return n <= GUEST_MEM_BYTES && addr <= GUEST_MEM_BYTES - n && (addr + n) <= (vm.mem.len as u64);
}

fn mem_read_u(vm: const Kx86Vm&, addr: u64, width: u64) -> u64, bool {
    if !mem_ok(vm, addr, width) { return 0, false; }
    var v: u64 = 0;
    for i in (width as i64) {
        v |= (vm.mem[(addr as i64) + i] as u64) << ((i as u64) * 8);
    }
    return v, true;
}

fn mem_write_u(vm: Kx86Vm&, addr: u64, width: u64, val: u64) -> bool {
    if !mem_ok(vm, addr, width) { return false; }
    for i in (width as i64) {
        vm.mem[(addr as i64) + i] = ((val >> ((i as u64) * 8)) & 0xFF) as u8;
    }
    return true;
}

fn mem_write_bytes(vm: Kx86Vm&, addr: u64, data: const u8[:]) -> bool {
    let n = data.len as u64;
    if !mem_ok(vm, addr, n) { return false; }
    for i in data.len { vm.mem[(addr as i64) + i] = data[i]; }
    return true;
}

fn mem_read_cstr(vm: const Kx86Vm&, addr: u64, out: u8[>..]&) -> bool {
    out.clear();
    if addr >= (vm.mem.len as u64) { return false; }
    var p = addr as i64;
    var lim: i64 = 0;
    while p < vm.mem.len && lim < 4096 {
        let c = vm.mem[p];
        if c == 0 { return true; }
        out.push(c);
        p += 1;
        lim += 1;
    }
    return true;
}

fn push64(vm: Kx86Vm&, v: u64) -> bool {
    if vm.regs[REG_RSP] < 8 { return false; }
    vm.regs[REG_RSP] -= 8;
    return mem_write_u(vm, vm.regs[REG_RSP], 8, v);
}

fn pop64(vm: Kx86Vm&) -> u64, bool {
    let v, ok = mem_read_u(vm, vm.regs[REG_RSP], 8);
    if !ok { return 0, false; }
    vm.regs[REG_RSP] += 8;
    return v, true;
}

fn mask_w(w: u64) -> u64 {
    if w == 1 { return 0xFF; }
    if w == 2 { return 0xFFFF; }
    if w == 4 { return 0xFFFFFFFF; }
    return 0xFFFFFFFFFFFFFFFF;
}

fn sign_ext(v: u64, w: u64) -> u64 {
    if w >= 8 { return v; }
    let shift = 64 - w * 8;
    return (((v << shift) as! i64) >> shift) as! u64;
}

fn read_gpr(vm: const Kx86Vm&, reg: i64, w: u64, has_rex: bool) -> u64 {
    if !has_rex && w == 1 && reg >= 4 && reg <= 7 {
        return (vm.regs[reg - 4] >> 8) & 0xFF;
    }
    return vm.regs[reg & 15] & mask_w(w);
}

fn write_gpr(vm: Kx86Vm&, reg: i64, w: u64, has_rex: bool, val: u64) {
    if !has_rex && w == 1 && reg >= 4 && reg <= 7 {
        let r = reg - 4;
        vm.regs[r] = (vm.regs[r] & ~0xFF00) | ((val & 0xFF) << 8);
        return;
    }
    let r = reg & 15;
    if w == 8 { vm.regs[r] = val; }
    else if w == 4 { vm.regs[r] = val & 0xFFFFFFFF; } // 32-bit write zero-extends to 64-bit!
    else if w == 2 { vm.regs[r] = (vm.regs[r] & ~0xFFFF) | (val & 0xFFFF); }
    else { vm.regs[r] = (vm.regs[r] & ~0xFF) | (val & 0xFF); }
}

fn set_flags_zsp(vm: Kx86Vm&, res: u64, w: u64) {
    let bits = mask_w(w);
    let r = res & bits;
    let sign = (1 as u64) << (w * 8 - 1);
    var p = r & 0xFF;
    p ^= p >> 4; p ^= p >> 2; p ^= p >> 1;
    vm.rflags &= ~0xC4; // clear ZF(64), SF(128), PF(4)
    if (p & 1) == 0 { vm.rflags |= 4; }
    if r == 0 { vm.rflags |= 64; }
    if (r & sign) != 0 { vm.rflags |= 128; }
}

// Load static x86_64 ELF64 binary into guest arena + initialize Linux x86_64 argc/argv/envp/auxv stack.
fn load_elf64(vm: Kx86Vm&, elf_bytes: const u8[:], argv: const u8[:][:], err: u8[>..]&) -> bool {
    err.clear();
    if elf_bytes.len < 64 || elf_bytes[0] != 0x7F || elf_bytes[1] != 0x45 || elf_bytes[2] != 0x4C || elf_bytes[3] != 0x46 {
        err.append("invalid ELF magic");
        return false;
    }
    if elf_bytes[4] != 2 || elf_bytes[5] != 1 {
        err.append("only 64-bit little-endian ELF64 supported");
        return false;
    }
    let e_type = le16(elf_bytes, 16);
    let e_machine = le16(elf_bytes, 18);
    if !x86_64_decode_ctx::validate_x86_64_segment(e_machine, e_type, 0, 0) {
        err.append("ELF is not EM_X86_64 executable/PIE");
        return false;
    }
    let e_entry = le64(elf_bytes, 24);
    let e_phoff = le64(elf_bytes, 32);
    let e_phentsize = le16(elf_bytes, 54) as u64;
    let e_phnum = le16(elf_bytes, 56) as i64;

    vm.mem.clear();
    vm.mem.resize(GUEST_MEM_BYTES as i64, 0);
    for i in 16 { vm.regs[i] = 0; vm.xmm_lo[i] = 0; vm.xmm_hi[i] = 0; }
    vm.rflags = 0x202;
    vm.fs_base = 0;
    vm.df = false;
    vm.exited = false;
    vm.exit_code = 0;
    vm.insns_executed = 0;
    vm.syscalls_executed = 0;
    vm.fds_open[0] = true; vm.fds_open[1] = true; vm.fds_open[2] = true;

    let bias: u64 = if e_type == x86_64_decode_ctx::ELF_TYPE_DYN { GUEST_LOAD_BASE } else { 0 };
    var max_end: u64 = GUEST_LOAD_BASE;
    var phdr_vaddr: u64 = 0;

    for i in e_phnum {
        let ph = (e_phoff + (i as u64) * e_phentsize) as i64;
        if ph + 56 > elf_bytes.len { err.append("truncated ELF program headers"); return false; }
        let p_type = le32(elf_bytes, ph);
        let p_off = le64(elf_bytes, ph + 8);
        let p_vaddr = le64(elf_bytes, ph + 16);
        let p_filesz = le64(elf_bytes, ph + 32);
        let p_memsz = le64(elf_bytes, ph + 40);
        if p_type == 6 { phdr_vaddr = p_vaddr + bias; }
        if p_type != 1 { continue; } // PT_LOAD only
        if !x86_64_decode_ctx::validate_x86_64_segment(e_machine, e_type, p_filesz, p_memsz) {
            err.append("invalid PT_LOAD segment bounds");
            return false;
        }
        let dst = p_vaddr + bias;
        if !mem_ok(vm, dst, p_memsz) || (p_off + p_filesz) > (elf_bytes.len as u64) {
            err.append("ELF segment exceeds 32 MiB guest arena");
            return false;
        }
        for k in (p_filesz as i64) {
            vm.mem[(dst as i64) + k] = elf_bytes[(p_off as i64) + k];
        }
        if dst + p_memsz > max_end { max_end = dst + p_memsz; }
    }

    vm.rip = e_entry + bias;
    vm.brk_cur = ((max_end + 4095) / 4096) * 4096;
    if vm.brk_cur < GUEST_BRK_DEFAULT { vm.brk_cur = GUEST_BRK_DEFAULT; }
    vm.mmap_cur = GUEST_MMAP_BASE;

    // Build standard Linux x86_64 initial user stack: strings + 16B AT_RANDOM + auxv + envp(NULL) + argv + argc
    var sp = GUEST_STACK_TOP;
    // 16 random bytes for AT_RANDOM
    sp -= 16;
    let rand_addr = sp;
    let _ = mem_write_u(vm, rand_addr, 8, 0x73656E656B5F3836);
    let _ = mem_write_u(vm, rand_addr + 8, 8, 0x323032365F6B7838);

    // Push argv strings
    var arg_addrs: u64[>..] = [];
    for i in argv.len {
        let slen = (argv[i].len + 1) as u64;
        sp -= slen;
        let _ = mem_write_bytes(vm, sp, argv[i]);
        let _ = mem_write_u(vm, sp + (argv[i].len as u64), 1, 0);
        arg_addrs.push(sp);
    }
    // 16-byte align stack before pushing auxv/envp/argv/argc
    sp &= ~15;
    let argc = arg_addrs.len as u64;
    // Ensure final RSP is 16-byte aligned (verified by x86_64_decode_ctx::is_valid_guest_stack_align!)
    let words = 1 + argc + 1 + 1 + 14; // argc + argv[0..n] + NULL + envp NULL + 7 auxv pairs
    if (words % 2) != 0 { sp -= 8; }
    vm.regs[REG_RSP] = sp;

    // Push auxv pairs (terminated by AT_NULL = 0)
    let _ = push64(vm, 0); let _ = push64(vm, 0);           // AT_NULL
    let _ = push64(vm, rand_addr); let _ = push64(vm, 25);  // AT_RANDOM
    let _ = push64(vm, 4096); let _ = push64(vm, 6);        // AT_PAGESZ
    let _ = push64(vm, vm.rip); let _ = push64(vm, 9);      // AT_ENTRY
    let _ = push64(vm, e_phnum as u64); let _ = push64(vm, 5); // AT_PHNUM
    let _ = push64(vm, e_phentsize); let _ = push64(vm, 4); // AT_PHENT
    let _ = push64(vm, if phdr_vaddr != 0 { phdr_vaddr } else { GUEST_LOAD_BASE + e_phoff }); let _ = push64(vm, 3); // AT_PHDR

    // envp = [NULL]
    let _ = push64(vm, 0);
    // argv = [arg0, ..., NULL]
    let _ = push64(vm, 0);
    var ai = arg_addrs.len - 1;
    while ai >= 0 {
        let _ = push64(vm, arg_addrs[ai]);
        ai -= 1;
    }
    // argc
    let _ = push64(vm, argc);
    if !x86_64_decode_ctx::is_valid_guest_stack_align(vm.regs[REG_RSP]) {
        err.append("guest initial stack alignment invariant failed");
        return false;
    }
    return true;
}

fn hex_byte_str(v: u8, out: u8[>..]&) {
    let hex = "0123456789ABCDEF";
    out.push(hex[((v >> 4) & 15) as i64]);
    out.push(hex[(v & 15) as i64]);
}

fn read_xmm_operand(vm: const Kx86Vm&, is_m: bool, loc: u64) -> u64, u64, bool {
    if is_m {
        let lo, o1 = mem_read_u(vm, loc, 8);
        let hi, o2 = mem_read_u(vm, loc + 8, 8);
        if !o1 || !o2 { return 0, 0, false; }
        return lo, hi, true;
    }
    let sr = (loc as i64) & 15;
    return vm.xmm_lo[sr], vm.xmm_hi[sr], true;
}

fn xmm_byte(lo: u64, hi: u64, idx: i64) -> u8 {
    if idx < 8 { return ((lo >> ((idx as u64) * 8)) & 0xFF) as u8; }
    return ((hi >> (((idx - 8) as u64) * 8)) & 0xFF) as u8;
}

fn xmm_set_byte(lo: u64&, hi: u64&, idx: i64, v: u8) {
    let b = v as u64;
    if idx < 8 {
        let sh = (idx as u64) * 8;
        lo = (lo & ~((0xFF as u64) << sh)) | (b << sh);
    } else {
        let sh = ((idx - 8) as u64) * 8;
        hi = (hi & ~((0xFF as u64) << sh)) | (b << sh);
    }
}

fn neg_errno(code: u64) -> u64 { return 0 - code; }

fn handle_syscall(vm: Kx86Vm&) {
    vm.syscalls_executed += 1;
    let nr = vm.regs[REG_RAX];
    let a0 = vm.regs[REG_RDI];
    let a1 = vm.regs[REG_RSI];
    let a2 = vm.regs[REG_RDX];
    let a3 = vm.regs[10]; // R10 in Linux x86_64 syscall ABI!

    if nr == knix_abi::SYS_EXIT || nr == knix_abi::SYS_EXIT_GROUP {
        vm.exit_code = (a0 & 0xFF) as i32;
        vm.exited = true;
        return;
    }
    if nr == knix_abi::SYS_WRITE {
        let fd = a0 as! i64;
        let cnt = a2;
        if (fd == 1 || fd == 2) && mem_ok(vm, a1, cnt) {
            let slice = vm.mem[(a1 as i64)..((a1 + cnt) as i64)];
            if vm.capture_io {
                if fd == 1 { vm.stdout_cap.append(slice); } else { vm.stderr_cap.append(slice); }
            } else {
                if fd == 1 { write_stdout(slice); } else { write_stderr(slice); }
            }
            vm.regs[REG_RAX] = cnt;
            return;
        }
        vm.regs[REG_RAX] = neg_errno(9); // EBADF
        return;
    }
    if nr == knix_abi::SYS_WRITEV {
        let fd = a0 as! i64;
        let iovcnt = a2 as! i64;
        if (fd == 1 || fd == 2) && iovcnt >= 0 && iovcnt <= 64 {
            var total: u64 = 0;
            for i in iovcnt {
                let base, ok1 = mem_read_u(vm, a1 + (i as u64) * 16, 8);
                let len, ok2 = mem_read_u(vm, a1 + (i as u64) * 16 + 8, 8);
                if !ok1 || !ok2 { break; }
                if len > 0 && mem_ok(vm, base, len) {
                    let sl = vm.mem[(base as i64)..((base + len) as i64)];
                    if vm.capture_io {
                        if fd == 1 { vm.stdout_cap.append(sl); } else { vm.stderr_cap.append(sl); }
                    } else {
                        if fd == 1 { write_stdout(sl); } else { write_stderr(sl); }
                    }
                    total += len;
                }
            }
            vm.regs[REG_RAX] = total;
            return;
        }
        vm.regs[REG_RAX] = neg_errno(9);
        return;
    }
    if nr == knix_abi::SYS_BRK {
        if a0 == 0 {
            vm.regs[REG_RAX] = vm.brk_cur;
        } else if a0 >= vm.brk_cur && a0 < GUEST_MMAP_BASE {
            vm.brk_cur = a0;
            vm.regs[REG_RAX] = vm.brk_cur;
        } else {
            vm.regs[REG_RAX] = vm.brk_cur;
        }
        return;
    }
    if nr == knix_abi::SYS_MMAP {
        let length = ((a1 + 4095) / 4096) * 4096;
        if a0 != 0 && (a3 & 0x10) != 0 && length > 0 && mem_ok(vm, a0, length) {
            // MAP_FIXED into already-reserved guest arena range (e.g., musl mallocng)
            for k in (length as i64) { vm.mem[(a0 as i64) + k] = 0; }
            vm.regs[REG_RAX] = a0;
            return;
        }
        if length > 0 && vm.mmap_cur + length < GUEST_STACK_TOP - 262144 {
            let addr = vm.mmap_cur;
            vm.mmap_cur += length;
            for k in (length as i64) { vm.mem[(addr as i64) + k] = 0; }
            vm.regs[REG_RAX] = addr;
        } else {
            vm.regs[REG_RAX] = neg_errno(12); // ENOMEM
        }
        return;
    }
    if nr == knix_abi::SYS_MPROTECT || nr == knix_abi::SYS_MUNMAP || nr == knix_abi::SYS_MADVISE {
        vm.regs[REG_RAX] = 0;
        return;
    }
    if nr == 158 { // SYS_ARCH_PRCTL
        if a0 == 0x1002 { // ARCH_SET_FS
            vm.fs_base = a1;
            vm.regs[REG_RAX] = 0;
            return;
        }
        if a0 == 0x1003 { // ARCH_GET_FS
            let _ = mem_write_u(vm, a1, 8, vm.fs_base);
            vm.regs[REG_RAX] = 0;
            return;
        }
        vm.regs[REG_RAX] = neg_errno(22);
        return;
    }
    if nr == knix_abi::SYS_UNAME {
        // struct utsname: 6 * 65 bytes = 390 bytes
        if mem_ok(vm, a0, 390) {
            for k in 390 { vm.mem[(a0 as i64) + k] = 0; }
            let _ = mem_write_bytes(vm, a0 + 0, "Linux");
            let _ = mem_write_bytes(vm, a0 + 65, "kvmm-x64");
            let _ = mem_write_bytes(vm, a0 + 130, "6.8.0-kvmm-tso");
            let _ = mem_write_bytes(vm, a0 + 195, "#1 SMP Pure-K kx86");
            let _ = mem_write_bytes(vm, a0 + 260, "x86_64");
            let _ = mem_write_bytes(vm, a0 + 325, "(none)");
            vm.regs[REG_RAX] = 0;
        } else {
            vm.regs[REG_RAX] = neg_errno(14);
        }
        return;
    }
    if nr == knix_abi::SYS_IOCTL {
        // TIOCGWINSZ (0x5413) -> return 80x24 or ENOTTY for musl stdout buffering
        vm.regs[REG_RAX] = neg_errno(25); // ENOTTY
        return;
    }
    if nr == knix_abi::SYS_GETPID || nr == 186 || nr == 218 { // getpid / gettid / set_tid_address
        vm.regs[REG_RAX] = 1001;
        return;
    }
    if nr == knix_abi::SYS_GETUID || nr == knix_abi::SYS_GETGID || nr == knix_abi::SYS_GETEUID || nr == knix_abi::SYS_GETEGID {
        vm.regs[REG_RAX] = 0;
        return;
    }
    if nr == 228 { // clock_gettime
        if mem_ok(vm, a1, 16) {
            let _ = mem_write_u(vm, a1, 8, 1798316000);
            let _ = mem_write_u(vm, a1 + 8, 8, 0);
            vm.regs[REG_RAX] = 0;
        } else {
            vm.regs[REG_RAX] = neg_errno(14);
        }
        return;
    }
    if nr == 318 { // getrandom
        if mem_ok(vm, a0, a1) {
            var seed: u64 = 0x9E3779B97F4A7C15 ^ vm.insns_executed;
            for k in (a1 as i64) {
                seed = seed * 6364136223846793005 + 1;
                vm.mem[(a0 as i64) + k] = ((seed >> 56) & 0xFF) as u8;
            }
            vm.regs[REG_RAX] = a1;
        } else {
            vm.regs[REG_RAX] = neg_errno(14);
        }
        return;
    }
    if nr == knix_abi::SYS_RT_SIGACTION || nr == knix_abi::SYS_RT_SIGPROCMASK || nr == 302 { // prlimit64
        let _ = a3;
        vm.regs[REG_RAX] = 0;
        return;
    }
    if nr == knix_abi::SYS_OPENAT || nr == knix_abi::SYS_OPEN {
        let p_addr = if nr == knix_abi::SYS_OPENAT { a1 } else { a0 };
        var path: u8[>..] = [];
        if mem_read_cstr(vm, p_addr, path) && path.len > 0 && os::file_exists(path[..]) {
            for fdi in 3..32 {
                if !vm.fds_open[fdi] {
                    vm.fds_open[fdi] = true;
                    vm.fd_pos[fdi] = 0;
                    vm.fd_paths[fdi] = "";
                    let n = if path.len < 255 { path.len } else { 255 };
                    for k in n { vm.fd_paths[fdi].push(path[k]); }
                    vm.regs[REG_RAX] = fdi as u64;
                    return;
                }
            }
        }
        vm.regs[REG_RAX] = neg_errno(2); // ENOENT
        return;
    }
    if nr == knix_abi::SYS_READ {
        let fd = a0 as! i64;
        if fd >= 3 && fd < 32 && vm.fds_open[fd] && mem_ok(vm, a1, a2) {
            var content: u8[>..] = [];
            if os::read_file(vm.fd_paths[fd][..], content) {
                let rem = if vm.fd_pos[fd] < content.len { content.len - vm.fd_pos[fd] } else { 0 };
                let take = if (rem as u64) < a2 { rem } else { a2 as i64 };
                for k in take { vm.mem[(a1 as i64) + k] = content[vm.fd_pos[fd] + k]; }
                vm.fd_pos[fd] += take;
                vm.regs[REG_RAX] = take as u64;
                return;
            }
        }
        vm.regs[REG_RAX] = neg_errno(9);
        return;
    }
    if nr == knix_abi::SYS_CLOSE {
        let fd = a0 as! i64;
        if fd >= 3 && fd < 32 { vm.fds_open[fd] = false; }
        vm.regs[REG_RAX] = 0;
        return;
    }
    // Unsupported syscall -> -ENOSYS
    vm.regs[REG_RAX] = neg_errno(38);
}

// Decode ModRM (+ optional SIB + displacement) returning (is_mem, reg_or_addr, reg_field, next_rip).
fn decode_modrm_ea(vm: const Kx86Vm&, pc: u64, rex_r: u32, rex_x: u32, rex_b: u32, fs_seg: bool, extra_imm: u64) -> bool, u64, i64, u64, bool {
    let mb, ok0 = mem_read_u(vm, pc, 1);
    if !ok0 { return false, 0, 0, pc, false; }
    var cur = pc + 1;
    let m, r_lo, rm_lo = x86_64_decode_ctx::decode_modrm(mb as u8);
    let reg_f = x86_64_decode_ctx::extend_gpr(r_lo, rex_r) as i64;
    let rm_reg = x86_64_decode_ctx::extend_gpr(rm_lo, rex_b) as i64;
    if m == 3 {
        return false, rm_reg as u64, reg_f, cur, true;
    }
    var ea: u64 = 0;
    var disp_sz: u64 = 0;
    var rip_rel = false;
    if rm_lo == 4 {
        let sb, ok1 = mem_read_u(vm, cur, 1);
        if !ok1 { return false, 0, 0, cur, false; }
        cur += 1;
        let scale, idx_lo, base_lo = x86_64_decode_ctx::decode_sib(sb as u8);
        let idx_r = x86_64_decode_ctx::extend_gpr(idx_lo, rex_x) as i64;
        let base_r = x86_64_decode_ctx::extend_gpr(base_lo, rex_b) as i64;
        if idx_r != 4 { ea += vm.regs[idx_r] * scale; }
        if m == 0 && base_lo == 5 { disp_sz = 4; }
        else { ea += vm.regs[base_r]; }
    } else if m == 0 && rm_lo == 5 {
        rip_rel = true;
        disp_sz = 4;
    } else {
        ea = vm.regs[rm_reg];
    }
    if m == 1 { disp_sz = 1; }
    if m == 2 { disp_sz = 4; }
    if disp_sz > 0 {
        let dv, ok2 = mem_read_u(vm, cur, disp_sz);
        if !ok2 { return false, 0, 0, cur, false; }
        cur += disp_sz;
        ea += sign_ext(dv, disp_sz);
    }
    if rip_rel { ea += cur + extra_imm; }
    if fs_seg { ea += vm.fs_base; }
    return true, ea, reg_f, cur, true;
}

fn read_rm(vm: const Kx86Vm&, is_mem: bool, loc: u64, w: u64, has_rex: bool) -> u64, bool {
    if is_mem { return mem_read_u(vm, loc, w); }
    return read_gpr(vm, loc as i64, w, has_rex), true;
}

fn write_rm(vm: Kx86Vm&, is_mem: bool, loc: u64, w: u64, has_rex: bool, val: u64) -> bool {
    if is_mem { return mem_write_u(vm, loc, w, val); }
    write_gpr(vm, loc as i64, w, has_rex, val);
    return true;
}

fn alu_op_from_grp(grp: i64) -> knix_x64_user::Op {
    if grp == 0 { return knix_x64_user::Op.Add; }
    if grp == 1 { return knix_x64_user::Op.Or; }
    if grp == 2 { return knix_x64_user::Op.AddCarry; }
    if grp == 3 { return knix_x64_user::Op.SubtractBorrow; }
    if grp == 4 { return knix_x64_user::Op.And; }
    if grp == 5 { return knix_x64_user::Op.Subtract; }
    if grp == 6 { return knix_x64_user::Op.Xor; }
    return knix_x64_user::Op.Compare;
}

fn exec_shift(vm: Kx86Vm&, grp: i64, val: u64, cnt_raw: u64, w: u64) -> u64 {
    let mask_cnt: u64 = if w == 8 { 63 } else { 31 };
    let cnt = cnt_raw & mask_cnt;
    let bits = mask_w(w);
    var v = val & bits;
    if cnt == 0 { return v; }
    let wbits = w * 8;
    var res: u64 = v;
    if grp == 4 || grp == 6 { // SHL / SAL
        res = (v << cnt) & bits;
        let cf = ((v >> (wbits - cnt)) & 1) != 0;
        vm.rflags = (vm.rflags & ~1) | (if cf { 1 } else { 0 });
        set_flags_zsp(vm, res, w);
    } else if grp == 5 { // SHR
        let cf = ((v >> (cnt - 1)) & 1) != 0;
        res = (v >> cnt) & bits;
        vm.rflags = (vm.rflags & ~1) | (if cf { 1 } else { 0 });
        set_flags_zsp(vm, res, w);
    } else if grp == 7 { // SAR
        let sv = sign_ext(v, w) as! i64;
        let cf = ((v >> (cnt - 1)) & 1) != 0;
        res = ((sv >> (cnt as i64)) as! u64) & bits;
        vm.rflags = (vm.rflags & ~1) | (if cf { 1 } else { 0 });
        set_flags_zsp(vm, res, w);
    } else if grp == 0 { // ROL
        let rcnt = cnt % wbits;
        res = if rcnt == 0 { v } else { ((v << rcnt) | (v >> (wbits - rcnt))) & bits };
    } else if grp == 1 { // ROR
        let rcnt = cnt % wbits;
        res = if rcnt == 0 { v } else { ((v >> rcnt) | (v << (wbits - rcnt))) & bits };
    }
    return res;
}

// Execute a single x86_64 instruction at vm.rip. Returns false on fault/unsupported opcode.
fn step_one(vm: Kx86Vm&, err: u8[>..]&) -> bool {
    var pc = vm.rip;
    var p66 = false;
    var p64 = false;
    var rep: u8 = 0;

    // 1. Legacy Prefixes
    for _ in 4 {
        let b, ok = mem_read_u(vm, pc, 1);
        if !ok { err.append("instruction fetch OOB"); return false; }
        let bb = b as u8;
        if bb == 0x66 { p66 = true; pc += 1; }
        else if bb == 0x64 { p64 = true; pc += 1; }
        else if bb == 0xF0 { pc += 1; } // LOCK (sequentially consistent in single-thread kx86)
        else if bb == 0xF2 || bb == 0xF3 { rep = bb; pc += 1; }
        else if bb == 0x2E || bb == 0x3E || bb == 0x67 { pc += 1; }
        else { break; }
    }

    // 2. REX Prefix via SMT-verified x86_64_decode_ctx::decode_rex
    var has_rex = false;
    var rex_w: u32 = 0; var rex_r: u32 = 0; var rex_x: u32 = 0; var rex_b: u32 = 0;
    let rb, ok_rb = mem_read_u(vm, pc, 1);
    if !ok_rb { err.append("fetch OOB at REX"); return false; }
    let is_rex, rw, rr, rx, rbl = x86_64_decode_ctx::decode_rex(rb as u8);
    if is_rex {
        has_rex = true; rex_w = rw; rex_r = rr; rex_x = rx; rex_b = rbl;
        pc += 1;
    }

    let op_raw, ok_op = mem_read_u(vm, pc, 1);
    if !ok_op { err.append("fetch OOB at opcode"); return false; }
    let op = op_raw as u8;
    pc += 1;
    let w: u64 = if rex_w != 0 { 8 } else if p66 { 2 } else { 4 };
    vm.insns_executed += 1;

    // 3. Two-Byte Opcodes (0x0F ...)
    if op == 0x0F {
        let op2_r, ok2 = mem_read_u(vm, pc, 1);
        if !ok2 { err.append("fetch OOB at 0F op2"); return false; }
        let op2 = op2_r as u8;
        pc += 1;

        if op2 == 0x05 { // SYSCALL
            vm.rip = pc;
            handle_syscall(vm);
            return true;
        }
        if op2 == 0x1E && rep == 0xF3 { // ENDBR64 (F3 0F 1E FA)
            vm.rip = pc + 1;
            return true;
        }
        if op2 == 0x1F { // Multi-byte NOP
            let _, _, _, next_pc, okm = decode_modrm_ea(vm, pc, rex_r, rex_x, rex_b, p64, 0);
            if !okm { return false; }
            vm.rip = next_pc;
            return true;
        }
        if op2 == 0xA2 { // CPUID
            let leaf = vm.regs[REG_RAX] & 0xFFFFFFFF;
            if leaf == 0 {
                vm.regs[REG_RAX] = 1;
                vm.regs[REG_RBX] = 0x756E6547; // "Genu"
                vm.regs[REG_RDX] = 0x49656E69; // "ineI"
                vm.regs[REG_RCX] = 0x6C65746E; // "ntel"
            } else if leaf == 1 {
                vm.regs[REG_RAX] = 0x000306A9;
                vm.regs[REG_RBX] = 0;
                vm.regs[REG_RCX] = 0x00180201; // SSE3 + SSSE3 + SSE4.1 + SSE4.2 + POPCNT
                vm.regs[REG_RDX] = 0x078BFBFF; // FPU + CMOV + MMX + SSE + SSE2
            } else {
                vm.regs[REG_RAX] = 0; vm.regs[REG_RBX] = 0; vm.regs[REG_RCX] = 0; vm.regs[REG_RDX] = 0;
            }
            vm.rip = pc;
            return true;
        }
        if op2 == 0x31 { // RDTSC
            let t = vm.insns_executed * 4;
            vm.regs[REG_RAX] = t & 0xFFFFFFFF;
            vm.regs[REG_RDX] = (t >> 32) & 0xFFFFFFFF;
            vm.rip = pc;
            return true;
        }
        if op2 >= 0x80 && op2 <= 0x8F { // Jcc rel32
            let d, okd = mem_read_u(vm, pc, 4);
            if !okd { return false; }
            let next = pc + 4;
            vm.rip = if knix_x64_user::condition(op2 & 0xF, vm.rflags) { next + sign_ext(d, 4) } else { next };
            return true;
        }
        if op2 >= 0x90 && op2 <= 0x9F { // SETcc r/m8
            let is_m, loc, _, next, okm = decode_modrm_ea(vm, pc, rex_r, rex_x, rex_b, p64, 0);
            if !okm { return false; }
            let bv: u64 = if knix_x64_user::condition(op2 & 0xF, vm.rflags) { 1 } else { 0 };
            if !write_rm(vm, is_m, loc, 1, has_rex, bv) { return false; }
            vm.rip = next;
            return true;
        }
        if op2 >= 0x40 && op2 <= 0x4F { // CMOVcc r, r/m
            let is_m, loc, reg_f, next, okm = decode_modrm_ea(vm, pc, rex_r, rex_x, rex_b, p64, 0);
            if !okm { return false; }
            if knix_x64_user::condition(op2 & 0xF, vm.rflags) {
                let v, okr = read_rm(vm, is_m, loc, w, has_rex);
                if !okr { return false; }
                write_gpr(vm, reg_f, w, has_rex, v);
            }
            vm.rip = next;
            return true;
        }
        if op2 == 0xB6 || op2 == 0xB7 || op2 == 0xBE || op2 == 0xBF { // MOVZX / MOVSX
            let sw: u64 = if op2 == 0xB6 || op2 == 0xBE { 1 } else { 2 };
            let is_m, loc, reg_f, next, okm = decode_modrm_ea(vm, pc, rex_r, rex_x, rex_b, p64, 0);
            if !okm { return false; }
            let v, okr = read_rm(vm, is_m, loc, sw, has_rex);
            if !okr { return false; }
            let out_v = if op2 >= 0xBE { sign_ext(v, sw) } else { v & mask_w(sw) };
            write_gpr(vm, reg_f, w, has_rex, out_v);
            vm.rip = next;
            return true;
        }
        if op2 == 0xAF { // IMUL r, r/m
            let is_m, loc, reg_f, next, okm = decode_modrm_ea(vm, pc, rex_r, rex_x, rex_b, p64, 0);
            if !okm { return false; }
            let rhs, okr = read_rm(vm, is_m, loc, w, has_rex);
            if !okr { return false; }
            let lhs = read_gpr(vm, reg_f, w, has_rex);
            let res = knix_x64_user::evaluate(knix_x64_user::Op.Multiply, w, lhs, rhs, vm.rflags);
            write_gpr(vm, reg_f, w, has_rex, res);
            vm.rip = next;
            return true;
        }
        if op2 == 0xB0 || op2 == 0xB1 { // CMPXCHG r/m, r
            let cw: u64 = if op2 == 0xB0 { 1 } else { w };
            let is_m, loc, reg_f, next, okm = decode_modrm_ea(vm, pc, rex_r, rex_x, rex_b, p64, 0);
            if !okm { return false; }
            let cur_v, okr = read_rm(vm, is_m, loc, cw, has_rex);
            if !okr { return false; }
            let acc = read_gpr(vm, REG_RAX, cw, has_rex);
            let _ = knix_x64_user::evaluate(knix_x64_user::Op.Compare, cw, acc, cur_v, vm.rflags);
            if acc == cur_v {
                let src = read_gpr(vm, reg_f, cw, has_rex);
                if !write_rm(vm, is_m, loc, cw, has_rex, src) { return false; }
            } else {
                write_gpr(vm, REG_RAX, cw, has_rex, cur_v);
            }
            vm.rip = next;
            return true;
        }
        if op2 == 0xC0 || op2 == 0xC1 { // XADD r/m, r
            let cw: u64 = if op2 == 0xC0 { 1 } else { w };
            let is_m, loc, reg_f, next, okm = decode_modrm_ea(vm, pc, rex_r, rex_x, rex_b, p64, 0);
            if !okm { return false; }
            let dst_v, okr = read_rm(vm, is_m, loc, cw, has_rex);
            if !okr { return false; }
            let src_v = read_gpr(vm, reg_f, cw, has_rex);
            let sum = knix_x64_user::evaluate(knix_x64_user::Op.Add, cw, dst_v, src_v, vm.rflags);
            if !write_rm(vm, is_m, loc, cw, has_rex, sum) { return false; }
            write_gpr(vm, reg_f, cw, has_rex, dst_v);
            vm.rip = next;
            return true;
        }
        if op2 >= 0xC8 && op2 <= 0xCF { // BSWAP r32/r64
            let r = x86_64_decode_ctx::extend_gpr((op2 & 7) as u32, rex_b) as i64;
            let bw: u64 = if rex_w != 0 { 8 } else { 4 };
            let v = read_gpr(vm, r, bw, has_rex);
            write_gpr(vm, r, bw, has_rex, knix_x64_user::byte_swap(v, bw));
            vm.rip = pc;
            return true;
        }
        if op2 == 0xBA { // BT / BTS / BTR / BTC r/m, imm8
            let is_m, loc, reg_f, next, okm = decode_modrm_ea(vm, pc, 0, rex_x, rex_b, p64, 1);
            if !okm { return false; }
            let imm, oki = mem_read_u(vm, next, 1);
            let v, okr = read_rm(vm, is_m, loc, w, has_rex);
            if !oki || !okr { return false; }
            let bit = imm & (w * 8 - 1);
            let old = (v >> bit) & 1;
            vm.rflags = (vm.rflags & ~1) | old;
            let grp = reg_f & 7;
            var nv = v;
            if grp == 5 { nv |= (1 as u64) << bit; }
            else if grp == 6 { nv &= ~((1 as u64) << bit); }
            else if grp == 7 { nv ^= (1 as u64) << bit; }
            if grp >= 5 && !write_rm(vm, is_m, loc, w, has_rex, nv) { return false; }
            vm.rip = next + 1;
            return true;
        }
        if op2 == 0xA3 || op2 == 0xAB || op2 == 0xB3 || op2 == 0xBB { // BT / BTS / BTR / BTC r/m, r
            let is_m, loc, reg_f, next, okm = decode_modrm_ea(vm, pc, rex_r, rex_x, rex_b, p64, 0);
            if !okm { return false; }
            let bit_idx = read_gpr(vm, reg_f, w, has_rex);
            let bit = bit_idx & (w * 8 - 1);
            var eff_loc = loc;
            if is_m {
                let sbit = sign_ext(bit_idx, w) as! i64;
                let wbits = (w * 8) as i64;
                let word_off = if sbit >= 0 { sbit / wbits } else { -(((-sbit) + wbits - 1) / wbits) };
                eff_loc = ((loc as! i64) + word_off * (w as i64)) as! u64;
            }
            let v, okr = read_rm(vm, is_m, eff_loc, w, has_rex);
            if !okr { return false; }
            let old = (v >> bit) & 1;
            vm.rflags = (vm.rflags & ~1) | old;
            var nv = v;
            if op2 == 0xAB { nv |= (1 as u64) << bit; }
            else if op2 == 0xB3 { nv &= ~((1 as u64) << bit); }
            else if op2 == 0xBB { nv ^= (1 as u64) << bit; }
            if op2 != 0xA3 && !write_rm(vm, is_m, eff_loc, w, has_rex, nv) { return false; }
            vm.rip = next;
            return true;
        }
        if op2 == 0xA4 || op2 == 0xA5 || op2 == 0xAC || op2 == 0xAD { // SHLD / SHRD
            let has_i = (op2 == 0xA4 || op2 == 0xAC);
            let is_m, loc, reg_f, next, okm = decode_modrm_ea(vm, pc, rex_r, rex_x, rex_b, p64, if has_i { 1 } else { 0 });
            if !okm { return false; }
            let dst_v, okr = read_rm(vm, is_m, loc, w, has_rex);
            if !okr { return false; }
            let src_v = read_gpr(vm, reg_f, w, has_rex);
            var cnt: u64 = vm.regs[REG_RCX] & 0xFF;
            var fin = next;
            if has_i {
                let im, oki = mem_read_u(vm, next, 1);
                if !oki { return false; }
                cnt = im; fin = next + 1;
            }
            cnt &= if w == 8 { 63 } else { 31 };
            let wbits = w * 8;
            if cnt > 0 && cnt < wbits {
                let res = if op2 == 0xA4 || op2 == 0xA5 {
                    ((dst_v << cnt) | (src_v >> (wbits - cnt))) & mask_w(w)
                } else {
                    ((dst_v >> cnt) | (src_v << (wbits - cnt))) & mask_w(w)
                };
                set_flags_zsp(vm, res, w);
                if !write_rm(vm, is_m, loc, w, has_rex, res) { return false; }
            }
            vm.rip = fin;
            return true;
        }
        if op2 == 0xB8 && rep == 0xF3 { // POPCNT r, r/m
            let is_m, loc, reg_f, next, okm = decode_modrm_ea(vm, pc, rex_r, rex_x, rex_b, p64, 0);
            if !okm { return false; }
            let v, okr = read_rm(vm, is_m, loc, w, has_rex);
            if !okr { return false; }
            var cnt: u64 = 0;
            var tmp = v & mask_w(w);
            while tmp != 0 { cnt += tmp & 1; tmp >>= 1; }
            write_gpr(vm, reg_f, w, has_rex, cnt);
            vm.rflags = (vm.rflags & ~0x8D5) | (if v == 0 { 64 } else { 0 });
            vm.rip = next;
            return true;
        }
        if op2 == 0xBC || op2 == 0xBD { // BSF / BSR / TZCNT / LZCNT
            let is_m, loc, reg_f, next, okm = decode_modrm_ea(vm, pc, rex_r, rex_x, rex_b, p64, 0);
            if !okm { return false; }
            let v, okr = read_rm(vm, is_m, loc, w, has_rex);
            if !okr { return false; }
            let wbits = (w * 8) as i64;
            if v == 0 {
                vm.rflags |= 64;
                if rep == 0xF3 { write_gpr(vm, reg_f, w, has_rex, wbits as u64); }
            } else {
                vm.rflags &= ~64;
                var idx: u64 = 0;
                if op2 == 0xBC {
                    for bi in wbits { if ((v >> (bi as u64)) & 1) != 0 { idx = bi as u64; break; } }
                } else {
                    var bi = wbits - 1;
                    while bi >= 0 { if ((v >> (bi as u64)) & 1) != 0 { idx = if rep == 0xF3 { ((wbits - 1 - bi) as u64) } else { (bi as u64) }; break; } bi -= 1; }
                }
                write_gpr(vm, reg_f, w, has_rex, idx);
            }
            vm.rip = next;
            return true;
        }
        // SSE/SSE2/SSSE3/XMM moves, logic, unpack, shuffle, shifts, comparisons, min/max, add/sub/mul
        if op2 == 0x10 || op2 == 0x11 || op2 == 0x28 || op2 == 0x29 || op2 == 0x6F || op2 == 0x7F {
            let is_m, loc, reg_f, next, okm = decode_modrm_ea(vm, pc, rex_r, rex_x, rex_b, p64, 0);
            if !okm { return false; }
            let is_store = (op2 == 0x11 || op2 == 0x29 || op2 == 0x7F);
            let xr = reg_f & 15;
            let is_sd = (op2 == 0x10 || op2 == 0x11) && rep == 0xF2;
            let is_ss = (op2 == 0x10 || op2 == 0x11) && rep == 0xF3;
            if is_store {
                if is_sd {
                    if is_m { if !mem_write_u(vm, loc, 8, vm.xmm_lo[xr]) { return false; } }
                    else { vm.xmm_lo[(loc as i64) & 15] = vm.xmm_lo[xr]; }
                } else if is_ss {
                    if is_m { if !mem_write_u(vm, loc, 4, vm.xmm_lo[xr] & 0xFFFFFFFF) { return false; } }
                    else {
                        let dr = (loc as i64) & 15;
                        vm.xmm_lo[dr] = (vm.xmm_lo[dr] & 0xFFFFFFFF00000000) | (vm.xmm_lo[xr] & 0xFFFFFFFF);
                    }
                } else if is_m {
                    if !mem_write_u(vm, loc, 8, vm.xmm_lo[xr]) || !mem_write_u(vm, loc + 8, 8, vm.xmm_hi[xr]) { return false; }
                } else {
                    let dr = (loc as i64) & 15;
                    vm.xmm_lo[dr] = vm.xmm_lo[xr]; vm.xmm_hi[dr] = vm.xmm_hi[xr];
                }
            } else {
                if is_sd {
                    if is_m {
                        let lo, o1 = mem_read_u(vm, loc, 8);
                        if !o1 { return false; }
                        vm.xmm_lo[xr] = lo; vm.xmm_hi[xr] = 0;
                    } else { vm.xmm_lo[xr] = vm.xmm_lo[(loc as i64) & 15]; }
                } else if is_ss {
                    if is_m {
                        let lo, o1 = mem_read_u(vm, loc, 4);
                        if !o1 { return false; }
                        vm.xmm_lo[xr] = lo & 0xFFFFFFFF; vm.xmm_hi[xr] = 0;
                    } else {
                        let sr = (loc as i64) & 15;
                        vm.xmm_lo[xr] = (vm.xmm_lo[xr] & 0xFFFFFFFF00000000) | (vm.xmm_lo[sr] & 0xFFFFFFFF);
                    }
                } else if is_m {
                    let lo, o1 = mem_read_u(vm, loc, 8); let hi, o2 = mem_read_u(vm, loc + 8, 8);
                    if !o1 || !o2 { return false; }
                    vm.xmm_lo[xr] = lo; vm.xmm_hi[xr] = hi;
                } else {
                    let sr = (loc as i64) & 15;
                    vm.xmm_lo[xr] = vm.xmm_lo[sr]; vm.xmm_hi[xr] = vm.xmm_hi[sr];
                }
            }
            vm.rip = next;
            return true;
        }
        if op2 == 0x12 || op2 == 0x13 || op2 == 0x16 || op2 == 0x17 { // MOVLPS/MOVHLPS/MOVHPS/MOVLHPS
            let is_m, loc, reg_f, next, okm = decode_modrm_ea(vm, pc, rex_r, rex_x, rex_b, p64, 0);
            if !okm { return false; }
            let xr = reg_f & 15;
            if op2 == 0x12 {
                if is_m { let v, o = mem_read_u(vm, loc, 8); if !o { return false; } vm.xmm_lo[xr] = v; }
                else { vm.xmm_lo[xr] = vm.xmm_hi[(loc as i64) & 15]; }
            } else if op2 == 0x13 {
                if is_m && !mem_write_u(vm, loc, 8, vm.xmm_lo[xr]) { return false; }
            } else if op2 == 0x16 {
                if is_m { let v, o = mem_read_u(vm, loc, 8); if !o { return false; } vm.xmm_hi[xr] = v; }
                else { vm.xmm_hi[xr] = vm.xmm_lo[(loc as i64) & 15]; }
            } else {
                if is_m && !mem_write_u(vm, loc, 8, vm.xmm_hi[xr]) { return false; }
            }
            vm.rip = next;
            return true;
        }
        if op2 == 0xEF || op2 == 0x57 || op2 == 0xEB || op2 == 0x56 || op2 == 0xDB || op2 == 0x54 || op2 == 0xDF || op2 == 0x55 { // PXOR/POR/PAND/PANDN
            let is_m, loc, reg_f, next, okm = decode_modrm_ea(vm, pc, rex_r, rex_x, rex_b, p64, 0);
            if !okm { return false; }
            let xr = reg_f & 15;
            let slo, shi, okx = read_xmm_operand(vm, is_m, loc);
            if !okx { return false; }
            if op2 == 0xEF || op2 == 0x57 { vm.xmm_lo[xr] ^= slo; vm.xmm_hi[xr] ^= shi; }
            else if op2 == 0xEB || op2 == 0x56 { vm.xmm_lo[xr] |= slo; vm.xmm_hi[xr] |= shi; }
            else if op2 == 0xDF || op2 == 0x55 { vm.xmm_lo[xr] = (~vm.xmm_lo[xr]) & slo; vm.xmm_hi[xr] = (~vm.xmm_hi[xr]) & shi; }
            else { vm.xmm_lo[xr] &= slo; vm.xmm_hi[xr] &= shi; }
            vm.rip = next;
            return true;
        }
        if op2 == 0x6E || op2 == 0x7E || op2 == 0xD6 { // MOVD/MOVQ xmm <-> r/m or xmm
            let is_m, loc, reg_f, next, okm = decode_modrm_ea(vm, pc, rex_r, rex_x, rex_b, p64, 0);
            if !okm { return false; }
            let xr = reg_f & 15;
            let mw: u64 = if op2 == 0xD6 || rep == 0xF3 || rex_w != 0 { 8 } else { 4 };
            if op2 == 0x6E {
                let v, okr = read_rm(vm, is_m, loc, mw, has_rex);
                if !okr { return false; }
                vm.xmm_lo[xr] = v; vm.xmm_hi[xr] = 0;
            } else if op2 == 0x7E && rep == 0xF3 {
                if is_m {
                    let v, okr = mem_read_u(vm, loc, 8);
                    if !okr { return false; }
                    vm.xmm_lo[xr] = v; vm.xmm_hi[xr] = 0;
                } else {
                    vm.xmm_lo[xr] = vm.xmm_lo[(loc as i64) & 15]; vm.xmm_hi[xr] = 0;
                }
            } else if op2 == 0xD6 {
                if is_m {
                    if !mem_write_u(vm, loc, 8, vm.xmm_lo[xr]) { return false; }
                } else {
                    let dr = (loc as i64) & 15;
                    vm.xmm_lo[dr] = vm.xmm_lo[xr]; vm.xmm_hi[dr] = 0;
                }
            } else {
                if !write_rm(vm, is_m, loc, mw, has_rex, vm.xmm_lo[xr]) { return false; }
            }
            vm.rip = next;
            return true;
        }
        if op2 == 0x60 || op2 == 0x61 || op2 == 0x62 || op2 == 0x68 || op2 == 0x69 || op2 == 0x6A || op2 == 0x6C || op2 == 0x6D {
            // PUNPCKL/H BW/WD/DQ/QDQ
            let is_m, loc, reg_f, next, okm = decode_modrm_ea(vm, pc, rex_r, rex_x, rex_b, p64, 0);
            if !okm { return false; }
            let xr = reg_f & 15;
            let slo, shi, okx = read_xmm_operand(vm, is_m, loc);
            if !okx { return false; }
            let dlo = vm.xmm_lo[xr]; let dhi = vm.xmm_hi[xr];
            if op2 == 0x6C {
                vm.xmm_hi[xr] = slo;
            } else if op2 == 0x6D {
                vm.xmm_lo[xr] = dhi; vm.xmm_hi[xr] = shi;
            } else if op2 == 0x60 || op2 == 0x68 { // BW
                let base_i: i64 = if op2 == 0x60 { 0 } else { 8 };
                var rlo: u64 = 0; var rhi: u64 = 0;
                for i in 8 {
                    xmm_set_byte(rlo, rhi, i * 2, xmm_byte(dlo, dhi, base_i + i));
                    xmm_set_byte(rlo, rhi, i * 2 + 1, xmm_byte(slo, shi, base_i + i));
                }
                vm.xmm_lo[xr] = rlo; vm.xmm_hi[xr] = rhi;
            } else if op2 == 0x61 || op2 == 0x69 { // WD
                let src_a = if op2 == 0x61 { dlo } else { dhi };
                let src_b = if op2 == 0x61 { slo } else { shi };
                vm.xmm_lo[xr] = (src_a & 0xFFFF) | ((src_b & 0xFFFF) << 16) | (((src_a >> 16) & 0xFFFF) << 32) | (((src_b >> 16) & 0xFFFF) << 48);
                vm.xmm_hi[xr] = ((src_a >> 32) & 0xFFFF) | (((src_b >> 32) & 0xFFFF) << 16) | (((src_a >> 48) & 0xFFFF) << 32) | (((src_b >> 48) & 0xFFFF) << 48);
            } else { // DQ (0x62 / 0x6A)
                let src_a = if op2 == 0x62 { dlo } else { dhi };
                let src_b = if op2 == 0x62 { slo } else { shi };
                vm.xmm_lo[xr] = (src_a & 0xFFFFFFFF) | ((src_b & 0xFFFFFFFF) << 32);
                vm.xmm_hi[xr] = ((src_a >> 32) & 0xFFFFFFFF) | (((src_b >> 32) & 0xFFFFFFFF) << 32);
            }
            vm.rip = next;
            return true;
        }
        if op2 == 0x64 || op2 == 0x65 || op2 == 0x66 || op2 == 0x74 || op2 == 0x75 || op2 == 0x76 {
            // PCMPGTB/W/D & PCMPEQB/W/D
            let is_m, loc, reg_f, next, okm = decode_modrm_ea(vm, pc, rex_r, rex_x, rex_b, p64, 0);
            if !okm { return false; }
            let xr = reg_f & 15;
            let slo, shi, okx = read_xmm_operand(vm, is_m, loc);
            if !okx { return false; }
            var rlo: u64 = 0; var rhi: u64 = 0;
            if op2 == 0x74 || op2 == 0x64 { // byte
                for bi in 8 {
                    let sh = (bi as u64) * 8;
                    let a0 = (vm.xmm_lo[xr] >> sh) & 0xFF; let b0 = (slo >> sh) & 0xFF;
                    let a1 = (vm.xmm_hi[xr] >> sh) & 0xFF; let b1 = (shi >> sh) & 0xFF;
                    let m0 = if op2 == 0x74 { a0 == b0 } else { ((a0 as u8) as! i8) > ((b0 as u8) as! i8) };
                    let m1 = if op2 == 0x74 { a1 == b1 } else { ((a1 as u8) as! i8) > ((b1 as u8) as! i8) };
                    if m0 { rlo |= (0xFF as u64) << sh; }
                    if m1 { rhi |= (0xFF as u64) << sh; }
                }
            } else if op2 == 0x75 || op2 == 0x65 { // word
                for wi in 4 {
                    let sh = (wi as u64) * 16;
                    let a0 = (vm.xmm_lo[xr] >> sh) & 0xFFFF; let b0 = (slo >> sh) & 0xFFFF;
                    let a1 = (vm.xmm_hi[xr] >> sh) & 0xFFFF; let b1 = (shi >> sh) & 0xFFFF;
                    let m0 = if op2 == 0x75 { a0 == b0 } else { ((a0 as u16) as! i16) > ((b0 as u16) as! i16) };
                    let m1 = if op2 == 0x75 { a1 == b1 } else { ((a1 as u16) as! i16) > ((b1 as u16) as! i16) };
                    if m0 { rlo |= (0xFFFF as u64) << sh; }
                    if m1 { rhi |= (0xFFFF as u64) << sh; }
                }
            } else { // dword (0x76 / 0x66)
                for di in 2 {
                    let sh = (di as u64) * 32;
                    let a0 = (vm.xmm_lo[xr] >> sh) & 0xFFFFFFFF; let b0 = (slo >> sh) & 0xFFFFFFFF;
                    let a1 = (vm.xmm_hi[xr] >> sh) & 0xFFFFFFFF; let b1 = (shi >> sh) & 0xFFFFFFFF;
                    let m0 = if op2 == 0x76 { a0 == b0 } else { ((a0 as u32) as! i32) > ((b0 as u32) as! i32) };
                    let m1 = if op2 == 0x76 { a1 == b1 } else { ((a1 as u32) as! i32) > ((b1 as u32) as! i32) };
                    if m0 { rlo |= (0xFFFFFFFF as u64) << sh; }
                    if m1 { rhi |= (0xFFFFFFFF as u64) << sh; }
                }
            }
            vm.xmm_lo[xr] = rlo; vm.xmm_hi[xr] = rhi;
            vm.rip = next;
            return true;
        }
        if op2 == 0xDA || op2 == 0xDE || op2 == 0xEA || op2 == 0xEE { // PMINUB / PMAXUB / PMINSW / PMAXSW
            let is_m, loc, reg_f, next, okm = decode_modrm_ea(vm, pc, rex_r, rex_x, rex_b, p64, 0);
            if !okm { return false; }
            let xr = reg_f & 15;
            let slo, shi, okx = read_xmm_operand(vm, is_m, loc);
            if !okx { return false; }
            var rlo: u64 = 0; var rhi: u64 = 0;
            if op2 == 0xDA || op2 == 0xDE {
                for bi in 8 {
                    let sh = (bi as u64) * 8;
                    let a0 = (vm.xmm_lo[xr] >> sh) & 0xFF; let b0 = (slo >> sh) & 0xFF;
                    let a1 = (vm.xmm_hi[xr] >> sh) & 0xFF; let b1 = (shi >> sh) & 0xFF;
                    let v0 = if op2 == 0xDA { (if a0 < b0 { a0 } else { b0 }) } else { (if a0 > b0 { a0 } else { b0 }) };
                    let v1 = if op2 == 0xDA { (if a1 < b1 { a1 } else { b1 }) } else { (if a1 > b1 { a1 } else { b1 }) };
                    rlo |= v0 << sh; rhi |= v1 << sh;
                }
            } else {
                for wi in 4 {
                    let sh = (wi as u64) * 16;
                    let a0 = ((vm.xmm_lo[xr] >> sh) as u16) as! i16; let b0 = ((slo >> sh) as u16) as! i16;
                    let a1 = ((vm.xmm_hi[xr] >> sh) as u16) as! i16; let b1 = ((shi >> sh) as u16) as! i16;
                    let v0 = if op2 == 0xEA { (if a0 < b0 { a0 } else { b0 }) } else { (if a0 > b0 { a0 } else { b0 }) };
                    let v1 = if op2 == 0xEA { (if a1 < b1 { a1 } else { b1 }) } else { (if a1 > b1 { a1 } else { b1 }) };
                    rlo |= ((v0 as! u16) as u64) << sh; rhi |= ((v1 as! u16) as u64) << sh;
                }
            }
            vm.xmm_lo[xr] = rlo; vm.xmm_hi[xr] = rhi;
            vm.rip = next;
            return true;
        }
        if op2 == 0xF4 { // PMULUDQ xmm, xmm/m128
            let is_m, loc, reg_f, next, okm = decode_modrm_ea(vm, pc, rex_r, rex_x, rex_b, p64, 0);
            if !okm { return false; }
            let xr = reg_f & 15;
            let slo, shi, okx = read_xmm_operand(vm, is_m, loc);
            if !okx { return false; }
            vm.xmm_lo[xr] = (vm.xmm_lo[xr] & 0xFFFFFFFF) * (slo & 0xFFFFFFFF);
            vm.xmm_hi[xr] = (vm.xmm_hi[xr] & 0xFFFFFFFF) * (shi & 0xFFFFFFFF);
            vm.rip = next;
            return true;
        }
        if op2 == 0xFC || op2 == 0xFD || op2 == 0xFE || op2 == 0xD4 || op2 == 0xF8 || op2 == 0xF9 || op2 == 0xFA || op2 == 0xFB {
            // PADDB/W/D/Q & PSUBB/W/D/Q
            let is_m, loc, reg_f, next, okm = decode_modrm_ea(vm, pc, rex_r, rex_x, rex_b, p64, 0);
            if !okm { return false; }
            let xr = reg_f & 15;
            let slo, shi, okx = read_xmm_operand(vm, is_m, loc);
            if !okx { return false; }
            let is_sub = (op2 >= 0xF8 && op2 <= 0xFB);
            if op2 == 0xD4 || op2 == 0xFB {
                if is_sub { vm.xmm_lo[xr] -= slo; vm.xmm_hi[xr] -= shi; }
                else { vm.xmm_lo[xr] += slo; vm.xmm_hi[xr] += shi; }
            } else if op2 == 0xFE || op2 == 0xFA {
                var rlo: u64 = 0; var rhi: u64 = 0;
                for di in 2 {
                    let sh = (di as u64) * 32;
                    let a0 = (vm.xmm_lo[xr] >> sh) & 0xFFFFFFFF; let b0 = (slo >> sh) & 0xFFFFFFFF;
                    let a1 = (vm.xmm_hi[xr] >> sh) & 0xFFFFFFFF; let b1 = (shi >> sh) & 0xFFFFFFFF;
                    rlo |= ((if is_sub { a0 - b0 } else { a0 + b0 }) & 0xFFFFFFFF) << sh;
                    rhi |= ((if is_sub { a1 - b1 } else { a1 + b1 }) & 0xFFFFFFFF) << sh;
                }
                vm.xmm_lo[xr] = rlo; vm.xmm_hi[xr] = rhi;
            } else if op2 == 0xFD || op2 == 0xF9 {
                var rlo: u64 = 0; var rhi: u64 = 0;
                for wi in 4 {
                    let sh = (wi as u64) * 16;
                    let a0 = (vm.xmm_lo[xr] >> sh) & 0xFFFF; let b0 = (slo >> sh) & 0xFFFF;
                    let a1 = (vm.xmm_hi[xr] >> sh) & 0xFFFF; let b1 = (shi >> sh) & 0xFFFF;
                    rlo |= ((if is_sub { a0 - b0 } else { a0 + b0 }) & 0xFFFF) << sh;
                    rhi |= ((if is_sub { a1 - b1 } else { a1 + b1 }) & 0xFFFF) << sh;
                }
                vm.xmm_lo[xr] = rlo; vm.xmm_hi[xr] = rhi;
            } else {
                var rlo: u64 = 0; var rhi: u64 = 0;
                for bi in 8 {
                    let sh = (bi as u64) * 8;
                    let a0 = (vm.xmm_lo[xr] >> sh) & 0xFF; let b0 = (slo >> sh) & 0xFF;
                    let a1 = (vm.xmm_hi[xr] >> sh) & 0xFF; let b1 = (shi >> sh) & 0xFF;
                    rlo |= ((if is_sub { a0 - b0 } else { a0 + b0 }) & 0xFF) << sh;
                    rhi |= ((if is_sub { a1 - b1 } else { a1 + b1 }) & 0xFF) << sh;
                }
                vm.xmm_lo[xr] = rlo; vm.xmm_hi[xr] = rhi;
            }
            vm.rip = next;
            return true;
        }
        if op2 == 0x71 || op2 == 0x72 || op2 == 0x73 { // PSRL/PSRA/PSLL W/D/Q/DQ imm8
            let _, loc, reg_f, next, okm = decode_modrm_ea(vm, pc, 0, rex_x, rex_b, p64, 1);
            if !okm { return false; }
            let imm, oki = mem_read_u(vm, next, 1);
            if !oki { return false; }
            let xr = (loc as i64) & 15;
            let grp = reg_f & 7;
            if op2 == 0x71 { // Word (16-bit)
                var rlo: u64 = 0; var rhi: u64 = 0;
                for wi in 4 {
                    let sh = (wi as u64) * 16;
                    let a0 = (vm.xmm_lo[xr] >> sh) & 0xFFFF; let a1 = (vm.xmm_hi[xr] >> sh) & 0xFFFF;
                    var v0: u64 = 0; var v1: u64 = 0;
                    if grp == 2 { v0 = if imm < 16 { a0 >> imm } else { 0 }; v1 = if imm < 16 { a1 >> imm } else { 0 }; }
                    else if grp == 4 { let c = if imm > 15 { 15 } else { imm }; v0 = ((((a0 as u16) as! i16) >> (c as i16)) as! u16) as u64; v1 = ((((a1 as u16) as! i16) >> (c as i16)) as! u16) as u64; }
                    else if grp == 6 { v0 = if imm < 16 { (a0 << imm) & 0xFFFF } else { 0 }; v1 = if imm < 16 { (a1 << imm) & 0xFFFF } else { 0 }; }
                    rlo |= v0 << sh; rhi |= v1 << sh;
                }
                vm.xmm_lo[xr] = rlo; vm.xmm_hi[xr] = rhi;
            } else if op2 == 0x72 { // Dword (32-bit)
                var rlo: u64 = 0; var rhi: u64 = 0;
                for di in 2 {
                    let sh = (di as u64) * 32;
                    let a0 = (vm.xmm_lo[xr] >> sh) & 0xFFFFFFFF; let a1 = (vm.xmm_hi[xr] >> sh) & 0xFFFFFFFF;
                    var v0: u64 = 0; var v1: u64 = 0;
                    if grp == 2 { v0 = if imm < 32 { a0 >> imm } else { 0 }; v1 = if imm < 32 { a1 >> imm } else { 0 }; }
                    else if grp == 4 { let c = if imm > 31 { 31 } else { imm }; v0 = ((((a0 as u32) as! i32) >> (c as i32)) as! u32) as u64; v1 = ((((a1 as u32) as! i32) >> (c as i32)) as! u32) as u64; }
                    else if grp == 6 { v0 = if imm < 32 { (a0 << imm) & 0xFFFFFFFF } else { 0 }; v1 = if imm < 32 { (a1 << imm) & 0xFFFFFFFF } else { 0 }; }
                    rlo |= v0 << sh; rhi |= v1 << sh;
                }
                vm.xmm_lo[xr] = rlo; vm.xmm_hi[xr] = rhi;
            } else { // Qword / Byte-shift DQ (0x73)
                if grp == 2 { // PSRLQ
                    vm.xmm_lo[xr] = if imm < 64 { vm.xmm_lo[xr] >> imm } else { 0 };
                    vm.xmm_hi[xr] = if imm < 64 { vm.xmm_hi[xr] >> imm } else { 0 };
                } else if grp == 6 { // PSLLQ
                    vm.xmm_lo[xr] = if imm < 64 { vm.xmm_lo[xr] << imm } else { 0 };
                    vm.xmm_hi[xr] = if imm < 64 { vm.xmm_hi[xr] << imm } else { 0 };
                } else if grp == 3 { // PSRLDQ (byte shift right)
                    let cnt = if imm > 16 { 16 } else { imm as i64 };
                    var rlo: u64 = 0; var rhi: u64 = 0;
                    for i in 16 {
                        if i + cnt < 16 { xmm_set_byte(rlo, rhi, i, xmm_byte(vm.xmm_lo[xr], vm.xmm_hi[xr], i + cnt)); }
                    }
                    vm.xmm_lo[xr] = rlo; vm.xmm_hi[xr] = rhi;
                } else if grp == 7 { // PSLLDQ (byte shift left)
                    let cnt = if imm > 16 { 16 } else { imm as i64 };
                    var rlo: u64 = 0; var rhi: u64 = 0;
                    for i in 16 {
                        if i >= cnt { xmm_set_byte(rlo, rhi, i, xmm_byte(vm.xmm_lo[xr], vm.xmm_hi[xr], i - cnt)); }
                    }
                    vm.xmm_lo[xr] = rlo; vm.xmm_hi[xr] = rhi;
                }
            }
            vm.rip = next + 1;
            return true;
        }
        if op2 == 0xD7 { // PMOVMSKB r32, xmm
            let _, loc, reg_f, next, okm = decode_modrm_ea(vm, pc, rex_r, rex_x, rex_b, p64, 0);
            if !okm { return false; }
            let sr = (loc as i64) & 15;
            var mask16: u64 = 0;
            for bi in 8 {
                if ((vm.xmm_lo[sr] >> ((bi as u64) * 8 + 7)) & 1) != 0 { mask16 |= 1 << (bi as u64); }
                if ((vm.xmm_hi[sr] >> ((bi as u64) * 8 + 7)) & 1) != 0 { mask16 |= 1 << ((bi + 8) as u64); }
            }
            write_gpr(vm, reg_f, 4, has_rex, mask16);
            vm.rip = next;
            return true;
        }
        if op2 == 0x70 { // PSHUFD (66) / PSHUFLW (F2) / PSHUFHW (F3)
            let is_m, loc, reg_f, next, okm = decode_modrm_ea(vm, pc, rex_r, rex_x, rex_b, p64, 1);
            if !okm { return false; }
            let imm, oki = mem_read_u(vm, next, 1);
            if !oki { return false; }
            let slo, shi, okx = read_xmm_operand(vm, is_m, loc);
            if !okx { return false; }
            let xr = reg_f & 15;
            if rep == 0xF2 { // PSHUFLW
                var ww: u64[4] = [slo & 0xFFFF, (slo >> 16) & 0xFFFF, (slo >> 32) & 0xFFFF, (slo >> 48) & 0xFFFF];
                vm.xmm_lo[xr] = ww[(imm & 3) as i64] | (ww[((imm >> 2) & 3) as i64] << 16) | (ww[((imm >> 4) & 3) as i64] << 32) | (ww[((imm >> 6) & 3) as i64] << 48);
                vm.xmm_hi[xr] = shi;
            } else if rep == 0xF3 { // PSHUFHW
                var ww: u64[4] = [shi & 0xFFFF, (shi >> 16) & 0xFFFF, (shi >> 32) & 0xFFFF, (shi >> 48) & 0xFFFF];
                vm.xmm_lo[xr] = slo;
                vm.xmm_hi[xr] = ww[(imm & 3) as i64] | (ww[((imm >> 2) & 3) as i64] << 16) | (ww[((imm >> 4) & 3) as i64] << 32) | (ww[((imm >> 6) & 3) as i64] << 48);
            } else { // PSHUFD (66)
                var d: u64[4] = [slo & 0xFFFFFFFF, (slo >> 32) & 0xFFFFFFFF, shi & 0xFFFFFFFF, (shi >> 32) & 0xFFFFFFFF];
                vm.xmm_lo[xr] = d[(imm & 3) as i64] | (d[((imm >> 2) & 3) as i64] << 32);
                vm.xmm_hi[xr] = d[((imm >> 4) & 3) as i64] | (d[((imm >> 6) & 3) as i64] << 32);
            }
            vm.rip = next + 1;
            return true;
        }
        if op2 == 0x38 { // 3-byte 0F 38 xx (PSHUFB)
            let op3_r, ok3 = mem_read_u(vm, pc, 1);
            if !ok3 { return false; }
            let op3 = op3_r as u8;
            pc += 1;
            if op3 == 0x00 { // PSHUFB
                let is_m, loc, reg_f, next, okm = decode_modrm_ea(vm, pc, rex_r, rex_x, rex_b, p64, 0);
                if !okm { return false; }
                let xr = reg_f & 15;
                let slo, shi, okx = read_xmm_operand(vm, is_m, loc);
                if !okx { return false; }
                var rlo: u64 = 0; var rhi: u64 = 0;
                for i in 16 {
                    let ctrl = xmm_byte(slo, shi, i);
                    if (ctrl & 0x80) == 0 {
                        xmm_set_byte(rlo, rhi, i, xmm_byte(vm.xmm_lo[xr], vm.xmm_hi[xr], (ctrl & 15) as i64));
                    }
                }
                vm.xmm_lo[xr] = rlo; vm.xmm_hi[xr] = rhi;
                vm.rip = next;
                return true;
            }
            err.append("unsupported 0F 38 opcode: 0x");
            hex_byte_str(op3, err);
            return false;
        }
        err.append("unsupported 0F opcode: 0x");
        hex_byte_str(op2, err);
        return false;
    }

    // 4. Primary 1-Byte Opcodes
    // ALU 0x00..0x3D (ADD, OR, ADC, SBB, AND, SUB, XOR, CMP)
    if op < 0x40 && (op & 7) <= 5 {
        let grp = ((op >> 3) & 7) as i64;
        let sub = op & 7;
        let aop = alu_op_from_grp(grp);
        let cw: u64 = if (sub & 1) == 0 { 1 } else { w };
        if sub == 4 || sub == 5 { // AL/RAX imm8/imm32
            let isz: u64 = if cw == 1 { 1 } else if cw == 2 { 2 } else { 4 };
            let imm_r, oki = mem_read_u(vm, pc, isz);
            if !oki { return false; }
            let rhs = if cw == 8 { sign_ext(imm_r, 4) } else { imm_r };
            let lhs = read_gpr(vm, REG_RAX, cw, has_rex);
            let res = knix_x64_user::evaluate(aop, cw, lhs, rhs, vm.rflags);
            if grp != 7 { write_gpr(vm, REG_RAX, cw, has_rex, res); }
            vm.rip = pc + isz;
            return true;
        }
        let is_m, loc, reg_f, next, okm = decode_modrm_ea(vm, pc, rex_r, rex_x, rex_b, p64, 0);
        if !okm { return false; }
        let rm_v, okr = read_rm(vm, is_m, loc, cw, has_rex);
        if !okr { return false; }
        let r_v = read_gpr(vm, reg_f, cw, has_rex);
        if sub < 2 {
            let res = knix_x64_user::evaluate(aop, cw, rm_v, r_v, vm.rflags);
            if grp != 7 && !write_rm(vm, is_m, loc, cw, has_rex, res) { return false; }
        } else {
            let res = knix_x64_user::evaluate(aop, cw, r_v, rm_v, vm.rflags);
            if grp != 7 { write_gpr(vm, reg_f, cw, has_rex, res); }
        }
        vm.rip = next;
        return true;
    }

    if op >= 0x50 && op <= 0x57 { // PUSH r64
        let r = x86_64_decode_ctx::extend_gpr((op & 7) as u32, rex_b) as i64;
        if !push64(vm, vm.regs[r]) { return false; }
        vm.rip = pc;
        return true;
    }
    if op >= 0x58 && op <= 0x5F { // POP r64
        let r = x86_64_decode_ctx::extend_gpr((op & 7) as u32, rex_b) as i64;
        let v, okp = pop64(vm);
        if !okp { return false; }
        vm.regs[r] = v;
        vm.rip = pc;
        return true;
    }
    if op == 0x63 { // MOVSXD r, r/m32
        let is_m, loc, reg_f, next, okm = decode_modrm_ea(vm, pc, rex_r, rex_x, rex_b, p64, 0);
        if !okm { return false; }
        let v, okr = read_rm(vm, is_m, loc, 4, has_rex);
        if !okr { return false; }
        write_gpr(vm, reg_f, w, has_rex, sign_ext(v, 4));
        vm.rip = next;
        return true;
    }
    if op == 0x68 || op == 0x6A { // PUSH imm32 / imm8
        let isz: u64 = if op == 0x68 { 4 } else { 1 };
        let v, oki = mem_read_u(vm, pc, isz);
        if !oki || !push64(vm, sign_ext(v, isz)) { return false; }
        vm.rip = pc + isz;
        return true;
    }
    if op == 0x69 || op == 0x6B { // IMUL r, r/m, imm
        let isz: u64 = if op == 0x6B { 1 } else if w == 2 { 2 } else { 4 };
        let is_m, loc, reg_f, next, okm = decode_modrm_ea(vm, pc, rex_r, rex_x, rex_b, p64, isz);
        if !okm { return false; }
        let lhs, okr = read_rm(vm, is_m, loc, w, has_rex);
        let imm, oki = mem_read_u(vm, next, isz);
        if !okr || !oki { return false; }
        let res = knix_x64_user::evaluate(knix_x64_user::Op.Multiply, w, lhs, sign_ext(imm, isz), vm.rflags);
        write_gpr(vm, reg_f, w, has_rex, res);
        vm.rip = next + isz;
        return true;
    }
    if op >= 0x70 && op <= 0x7F { // Jcc rel8
        let d, okd = mem_read_u(vm, pc, 1);
        if !okd { return false; }
        let next = pc + 1;
        vm.rip = if knix_x64_user::condition(op & 0xF, vm.rflags) { next + sign_ext(d, 1) } else { next };
        return true;
    }
    if op == 0x80 || op == 0x81 || op == 0x83 { // ALU r/m, imm
        let cw: u64 = if op == 0x80 { 1 } else { w };
        let isz: u64 = if op == 0x80 || op == 0x83 { 1 } else if cw == 2 { 2 } else { 4 };
        let is_m, loc, reg_f, next, okm = decode_modrm_ea(vm, pc, 0, rex_x, rex_b, p64, isz);
        if !okm { return false; }
        let lhs, okr = read_rm(vm, is_m, loc, cw, has_rex);
        let imm, oki = mem_read_u(vm, next, isz);
        if !okr || !oki { return false; }
        let rhs = if op == 0x83 || cw == 8 { sign_ext(imm, isz) } else { imm };
        let grp = reg_f & 7;
        let res = knix_x64_user::evaluate(alu_op_from_grp(grp), cw, lhs, rhs, vm.rflags);
        if grp != 7 && !write_rm(vm, is_m, loc, cw, has_rex, res) { return false; }
        vm.rip = next + isz;
        return true;
    }
    if op == 0x84 || op == 0x85 { // TEST r/m, r
        let cw: u64 = if op == 0x84 { 1 } else { w };
        let is_m, loc, reg_f, next, okm = decode_modrm_ea(vm, pc, rex_r, rex_x, rex_b, p64, 0);
        if !okm { return false; }
        let lhs, okr = read_rm(vm, is_m, loc, cw, has_rex);
        if !okr { return false; }
        let rhs = read_gpr(vm, reg_f, cw, has_rex);
        let _ = knix_x64_user::evaluate(knix_x64_user::Op.And, cw, lhs, rhs, vm.rflags);
        vm.rip = next;
        return true;
    }
    if op == 0x86 || op == 0x87 { // XCHG r/m, r
        let cw: u64 = if op == 0x86 { 1 } else { w };
        let is_m, loc, reg_f, next, okm = decode_modrm_ea(vm, pc, rex_r, rex_x, rex_b, p64, 0);
        if !okm { return false; }
        let a, okr = read_rm(vm, is_m, loc, cw, has_rex);
        if !okr { return false; }
        let b = read_gpr(vm, reg_f, cw, has_rex);
        if !write_rm(vm, is_m, loc, cw, has_rex, b) { return false; }
        write_gpr(vm, reg_f, cw, has_rex, a);
        vm.rip = next;
        return true;
    }
    if op >= 0x88 && op <= 0x8B { // MOV r/m <-> r
        let cw: u64 = if (op & 1) == 0 { 1 } else { w };
        let is_m, loc, reg_f, next, okm = decode_modrm_ea(vm, pc, rex_r, rex_x, rex_b, p64, 0);
        if !okm { return false; }
        if op < 0x8A {
            if !write_rm(vm, is_m, loc, cw, has_rex, read_gpr(vm, reg_f, cw, has_rex)) { return false; }
        } else {
            let v, okr = read_rm(vm, is_m, loc, cw, has_rex);
            if !okr { return false; }
            write_gpr(vm, reg_f, cw, has_rex, v);
        }
        vm.rip = next;
        return true;
    }
    if op == 0x8D { // LEA r, m
        let is_m, loc, reg_f, next, okm = decode_modrm_ea(vm, pc, rex_r, rex_x, rex_b, false, 0);
        if !okm || !is_m { return false; }
        write_gpr(vm, reg_f, w, has_rex, loc);
        vm.rip = next;
        return true;
    }
    if op == 0x90 && rex_b == 0 { vm.rip = pc; return true; } // NOP
    if op >= 0x90 && op <= 0x97 { // XCHG rAX, r
        let r = x86_64_decode_ctx::extend_gpr((op & 7) as u32, rex_b) as i64;
        let a = read_gpr(vm, REG_RAX, w, has_rex);
        let b = read_gpr(vm, r, w, has_rex);
        write_gpr(vm, REG_RAX, w, has_rex, b);
        write_gpr(vm, r, w, has_rex, a);
        vm.rip = pc;
        return true;
    }
    if op == 0x98 { // CBW / CWDE / CDQE
        let sw: u64 = w / 2;
        let v = read_gpr(vm, REG_RAX, sw, has_rex);
        write_gpr(vm, REG_RAX, w, has_rex, sign_ext(v, sw));
        vm.rip = pc;
        return true;
    }
    if op == 0x99 { // CWD / CDQ / CQO
        let v = read_gpr(vm, REG_RAX, w, has_rex);
        let neg = (v & ((1 as u64) << (w * 8 - 1))) != 0;
        write_gpr(vm, REG_RDX, w, has_rex, if neg { 0xFFFFFFFFFFFFFFFF } else { 0 });
        vm.rip = pc;
        return true;
    }
    if op == 0xA4 || op == 0xA5 || op == 0xAA || op == 0xAB || op == 0xAC || op == 0xAD || op == 0xAE || op == 0xAF {
        // String ops (MOVS/STOS/LODS/SCAS) with optional REP/REPE/REPNE
        let cw: u64 = if (op & 1) == 0 { 1 } else { w };
        let step_d: i64 = if vm.df { -(cw as i64) } else { cw as i64 };
        let is_rep = rep != 0;
        var iters: u64 = if is_rep { vm.regs[REG_RCX] } else { 1 };
        if iters > 16777216 { iters = 16777216; }
        for _ in (iters as i64) {
            if op == 0xA4 || op == 0xA5 { // MOVS
                let v, okr = mem_read_u(vm, vm.regs[REG_RSI], cw);
                if !okr || !mem_write_u(vm, vm.regs[REG_RDI], cw, v) { return false; }
                vm.regs[REG_RSI] = ((vm.regs[REG_RSI] as! i64) + step_d) as! u64;
                vm.regs[REG_RDI] = ((vm.regs[REG_RDI] as! i64) + step_d) as! u64;
            } else if op == 0xAA || op == 0xAB { // STOS
                if !mem_write_u(vm, vm.regs[REG_RDI], cw, read_gpr(vm, REG_RAX, cw, has_rex)) { return false; }
                vm.regs[REG_RDI] = ((vm.regs[REG_RDI] as! i64) + step_d) as! u64;
            } else if op == 0xAC || op == 0xAD { // LODS
                let v, okr = mem_read_u(vm, vm.regs[REG_RSI], cw);
                if !okr { return false; }
                write_gpr(vm, REG_RAX, cw, has_rex, v);
                vm.regs[REG_RSI] = ((vm.regs[REG_RSI] as! i64) + step_d) as! u64;
            } else { // SCAS
                let v, okr = mem_read_u(vm, vm.regs[REG_RDI], cw);
                if !okr { return false; }
                let _ = knix_x64_user::evaluate(knix_x64_user::Op.Compare, cw, read_gpr(vm, REG_RAX, cw, has_rex), v, vm.rflags);
                vm.regs[REG_RDI] = ((vm.regs[REG_RDI] as! i64) + step_d) as! u64;
                if is_rep {
                    vm.regs[REG_RCX] -= 1;
                    let zf = (vm.rflags & 64) != 0;
                    if (rep == 0xF3 && !zf) || (rep == 0xF2 && zf) { break; }
                    continue;
                }
            }
            if is_rep { vm.regs[REG_RCX] -= 1; }
        }
        vm.rip = pc;
        return true;
    }
    if op == 0xA8 || op == 0xA9 { // TEST AL/rAX, imm
        let cw: u64 = if op == 0xA8 { 1 } else { w };
        let isz: u64 = if cw == 1 { 1 } else if cw == 2 { 2 } else { 4 };
        let imm, oki = mem_read_u(vm, pc, isz);
        if !oki { return false; }
        let rhs = if cw == 8 { sign_ext(imm, 4) } else { imm };
        let _ = knix_x64_user::evaluate(knix_x64_user::Op.And, cw, read_gpr(vm, REG_RAX, cw, has_rex), rhs, vm.rflags);
        vm.rip = pc + isz;
        return true;
    }
    if op >= 0xB0 && op <= 0xBF { // MOV r, imm
        let cw: u64 = if op < 0xB8 { 1 } else { w };
        let r = x86_64_decode_ctx::extend_gpr((op & 7) as u32, rex_b) as i64;
        let imm, oki = mem_read_u(vm, pc, cw);
        if !oki { return false; }
        write_gpr(vm, r, cw, has_rex, imm);
        vm.rip = pc + cw;
        return true;
    }
    if op == 0xC0 || op == 0xC1 || op == 0xD0 || op == 0xD1 || op == 0xD2 || op == 0xD3 { // Shifts/Rotates
        let cw: u64 = if (op & 1) == 0 { 1 } else { w };
        let has_imm = (op == 0xC0 || op == 0xC1);
        let is_m, loc, reg_f, next, okm = decode_modrm_ea(vm, pc, 0, rex_x, rex_b, p64, if has_imm { 1 } else { 0 });
        if !okm { return false; }
        let v, okr = read_rm(vm, is_m, loc, cw, has_rex);
        if !okr { return false; }
        var cnt: u64 = 1;
        var fin_pc = next;
        if has_imm {
            let im, oki = mem_read_u(vm, next, 1);
            if !oki { return false; }
            cnt = im; fin_pc = next + 1;
        } else if op >= 0xD2 {
            cnt = vm.regs[REG_RCX] & 0xFF;
        }
        let res = exec_shift(vm, reg_f & 7, v, cnt, cw);
        if !write_rm(vm, is_m, loc, cw, has_rex, res) { return false; }
        vm.rip = fin_pc;
        return true;
    }
    if op == 0xC3 { // RET
        let ret_addr, okp = pop64(vm);
        if !okp { return false; }
        vm.rip = ret_addr;
        return true;
    }
    if op == 0xC6 || op == 0xC7 { // MOV r/m, imm
        let cw: u64 = if op == 0xC6 { 1 } else { w };
        let isz: u64 = if cw == 1 { 1 } else if cw == 2 { 2 } else { 4 };
        let is_m, loc, _, next, okm = decode_modrm_ea(vm, pc, 0, rex_x, rex_b, p64, isz);
        if !okm { return false; }
        let imm, oki = mem_read_u(vm, next, isz);
        if !oki { return false; }
        let v = if cw == 8 { sign_ext(imm, 4) } else { imm };
        if !write_rm(vm, is_m, loc, cw, has_rex, v) { return false; }
        vm.rip = next + isz;
        return true;
    }
    if op == 0xC9 { // LEAVE
        vm.regs[REG_RSP] = vm.regs[REG_RBP];
        let bp, okp = pop64(vm);
        if !okp { return false; }
        vm.regs[REG_RBP] = bp;
        vm.rip = pc;
        return true;
    }
    if op == 0xE8 { // CALL rel32
        let d, okd = mem_read_u(vm, pc, 4);
        if !okd { return false; }
        let next = pc + 4;
        if !push64(vm, next) { return false; }
        vm.rip = next + sign_ext(d, 4);
        return true;
    }
    if op == 0xE9 || op == 0xEB { // JMP rel32 / rel8
        let isz: u64 = if op == 0xE9 { 4 } else { 1 };
        let d, okd = mem_read_u(vm, pc, isz);
        if !okd { return false; }
        vm.rip = pc + isz + sign_ext(d, isz);
        return true;
    }
    if op == 0xF6 || op == 0xF7 { // TEST / NOT / NEG / MUL / IMUL / DIV / IDIV
        let cw: u64 = if op == 0xF6 { 1 } else { w };
        // Peek ModRM reg field to know if immediate follows (grp 0/1 = TEST)
        let peek_m, ok_pm = mem_read_u(vm, pc, 1);
        if !ok_pm { return false; }
        let grp = (((peek_m as u8) >> 3) & 7) as i64;
        let isz: u64 = if grp <= 1 { (if cw == 1 { 1 } else if cw == 2 { 2 } else { 4 }) } else { 0 };
        let is_m, loc, _, next, okm = decode_modrm_ea(vm, pc, 0, rex_x, rex_b, p64, isz);
        if !okm { return false; }
        let v, okr = read_rm(vm, is_m, loc, cw, has_rex);
        if !okr { return false; }
        if grp <= 1 {
            let imm, oki = mem_read_u(vm, next, isz);
            if !oki { return false; }
            let rhs = if cw == 8 { sign_ext(imm, 4) } else { imm };
            let _ = knix_x64_user::evaluate(knix_x64_user::Op.And, cw, v, rhs, vm.rflags);
            vm.rip = next + isz;
            return true;
        }
        if grp == 2 { // NOT
            if !write_rm(vm, is_m, loc, cw, has_rex, (~v) & mask_w(cw)) { return false; }
        } else if grp == 3 { // NEG
            let res = knix_x64_user::evaluate(knix_x64_user::Op.Subtract, cw, 0, v, vm.rflags);
            if !write_rm(vm, is_m, loc, cw, has_rex, res) { return false; }
        } else if grp == 4 || grp == 5 { // MUL / IMUL
            let lo, hi, ov = knix_x64_user::wide_multiply(cw, read_gpr(vm, REG_RAX, cw, has_rex), v, grp == 5);
            if cw == 1 {
                write_gpr(vm, REG_RAX, 2, has_rex, (lo & 0xFF) | ((hi & 0xFF) << 8));
            } else {
                write_gpr(vm, REG_RAX, cw, has_rex, lo);
                write_gpr(vm, REG_RDX, cw, has_rex, hi);
            }
            vm.rflags = (vm.rflags & ~0x801) | (if ov { 0x801 } else { 0 });
        } else { // DIV / IDIV
            let upper = if cw == 1 { (vm.regs[REG_RAX] >> 8) & 0xFF } else { read_gpr(vm, REG_RDX, cw, has_rex) };
            let lower = read_gpr(vm, REG_RAX, cw, has_rex);
            let q, rem, okd = knix_x64_user::divide(cw, upper, lower, v, grp == 7);
            if !okd { err.append("x86_64 divide exception"); return false; }
            if cw == 1 {
                write_gpr(vm, REG_RAX, 2, has_rex, (q & 0xFF) | ((rem & 0xFF) << 8));
            } else {
                write_gpr(vm, REG_RAX, cw, has_rex, q);
                write_gpr(vm, REG_RDX, cw, has_rex, rem);
            }
        }
        vm.rip = next;
        return true;
    }
    if op == 0xFC || op == 0xFD { // CLD / STD
        vm.df = (op == 0xFD);
        vm.rip = pc;
        return true;
    }
    if op == 0xFE || op == 0xFF { // INC / DEC / CALL r/m64 / JMP r/m64 / PUSH r/m64
        let is_m, loc, reg_f, next, okm = decode_modrm_ea(vm, pc, 0, rex_x, rex_b, p64, 0);
        if !okm { return false; }
        let grp = reg_f & 7;
        let cw: u64 = if op == 0xFE { 1 } else if grp == 2 || grp == 4 || grp == 6 { 8 } else { w };
        let v, okr = read_rm(vm, is_m, loc, cw, has_rex);
        if !okr { return false; }
        if grp == 0 || grp == 1 { // INC / DEC (preserve CF!)
            let old_cf = vm.rflags & 1;
            let res = knix_x64_user::evaluate(if grp == 0 { knix_x64_user::Op.Add } else { knix_x64_user::Op.Subtract }, cw, v, 1, vm.rflags);
            vm.rflags = (vm.rflags & ~1) | old_cf;
            if !write_rm(vm, is_m, loc, cw, has_rex, res) { return false; }
            vm.rip = next;
            return true;
        }
        if grp == 2 { // CALL r/m64
            if !push64(vm, next) { return false; }
            vm.rip = v;
            return true;
        }
        if grp == 4 { // JMP r/m64
            vm.rip = v;
            return true;
        }
        if grp == 6 { // PUSH r/m64
            if !push64(vm, v) { return false; }
            vm.rip = next;
            return true;
        }
    }

    if op == 0x9B { vm.rip = pc; return true; } // FWAIT / WAIT
    err.append("unsupported x86_64 opcode: 0x");
    hex_byte_str(op, err);
    return false;
}

fn run_elf_file(path: const u8[:], argv: const u8[:][:], capture_io: bool, vm: Kx86Vm&, err: u8[>..]&) -> bool {
    err.clear();
    var elf: u8[>..] = [];
    if !os::read_file(path, elf) {
        err.append(str("failed to read x86_64 ELF: ", path)[..]);
        return false;
    }
    vm.capture_io = capture_io;
    vm.stdout_cap.clear();
    vm.stderr_cap.clear();
    if !load_elf64(vm, elf[..], argv, err) { return false; }
    while !vm.exited && vm.insns_executed < MAX_INSN_BUDGET {
        if !step_one(vm, err) { return false; }
    }
    if !vm.exited {
        err.append("x86_64 step budget exceeded");
        return false;
    }
    return true;
}
