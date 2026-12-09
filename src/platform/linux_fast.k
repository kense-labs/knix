namespace knix_linux_fast;

// Fixed layout relative to fast_base (mapped outside GuestMemory and seccomp windows).
let PAGE_SIZE: u64 = 4096;
let CODE_OFFSET: u64 = 0x0000;
let STATE_OFFSET: u64 = 0x1000;
let OFFSETS_OFFSET: u64 = 0x2000;
let SNAPSHOT_OFFSET: u64 = 0x3000;
let SHARED_BYTES: u64 = 0x2000; // 1 page FAST_STATE (RO in worker) + 1 page FAST_OFFSETS (RW).
let ENTRY_OFFSET: u64 = 0x000;
let ENTRY_R9_OFFSET: u64 = 0x010;

let MAX_FILES: i64 = 4;
let MAX_SPANS: i64 = 8;
let MAX_IO: u64 = 65536;

// Word offsets inside FAST_STATE (page 0 of shared memfd).
let S_ENABLED: u64 = 0x000;
let S_SNAPSHOT: u64 = 0x008;
let S_IDS: u64 = 0x010;       // 6 x u64: pid, tid, uid, euid, gid, egid
let S_NUM_FILES: u64 = 0x040;
let S_NUM_SPANS: u64 = 0x048;
let S_FILES: u64 = 0x050;     // 4 x 32B: +0 fd, +8 data_start, +16 size, +24 reserved
let S_SPANS: u64 = 0x0d0;     // 8 x 16B: +0 start, +8 limit

// Byte offsets inside FAST_OFFSETS (page 1 of shared memfd).
let O_POS: u64 = 0x000;       // 4 x u64
let O_DIRTY: u64 = 0x020;     // 4 x u64
let O_SCRATCH: u64 = 0x100;   // 8 x u64 (x86-64 register save area; never touches guest RSP)

let ARM64_SVC0: u32 = 0xd4000001;
let ARM64_RET: u32 = 0xd65f03c0;

struct Range {
    start: u64 = 0,
    limit: u64 = 0,
}

fn page_align(size: u64) -> u64 {
    return (size + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1);
}

fn total_bytes(file_bytes: u64) -> u64 {
    return SNAPSHOT_OFFSET + page_align(file_bytes);
}

fn overlaps_any(start: u64, limit: u64, used: const Range[:]) -> bool {
    for r in used {
        if start < r.limit && r.start < limit { return true; }
    }
    return false;
}

// Pick a page-aligned base close to executable segments (within +/-128 MiB for AArch64 b rel26)
// that does not overlap any ELF segment, stack, or arena reservation.
fn choose_base(exec_anchor: u64, file_bytes: u64, used: const Range[:], user_limit: u64) -> u64 {
    if exec_anchor == 0 { return 0; }
    let need = total_bytes(file_bytes);
    let step: u64 = 0x100000; // 1 MiB stride
    var candidate = (exec_anchor + 0xfffff) & ~(step - 1);
    for _ in 64 {
        if candidate >= PAGE_SIZE * 16 && candidate <= user_limit - need &&
           !overlaps_any(candidate, candidate + need, used) {
            return candidate;
        }
        if candidate > user_limit - step { break; }
        candidate += step;
    }
    return 0;
}

// ---------- x86-64 Machine Code Emitter ----------

struct X64Asm {
    code: u8[1024] = [0; 1024],
    len: i64 = 0,
    labels: i64[32] = [-1; 32],
    fix_pos: i64[64] = [0; 64],
    fix_lbl: i64[64] = [0; 64],
    fixes: i64 = 0,
}

fn x_b(a: X64Asm&, v: u8) { a.code[a.len] = v; a.len += 1; }
fn x_bytes(a: X64Asm&, data: const u8[:]) { for b in data { x_b(a, b); } }
fn x_u32(a: X64Asm&, v: u32) {
    x_b(a, (v & 255) as u8);
    x_b(a, ((v >> 8) & 255) as u8);
    x_b(a, ((v >> 16) & 255) as u8);
    x_b(a, ((v >> 24) & 255) as u8);
}
fn x_mark(a: X64Asm&, label: i64) { a.labels[label] = a.len; }
fn x_rel32(a: X64Asm&, label: i64) {
    a.fix_pos[a.fixes] = a.len;
    a.fix_lbl[a.fixes] = label;
    a.fixes += 1;
    x_u32(a, 0);
}
fn x_jmp(a: X64Asm&, label: i64) { x_b(a, 0xe9); x_rel32(a, label); }
fn x_jcc(a: X64Asm&, cc: u8, label: i64) { x_b(a, 0x0f); x_b(a, cc); x_rel32(a, label); }

fn x_resolve(a: X64Asm&) -> bool {
    for i in a.fixes {
        let pos = a.fix_pos[i];
        let target = a.labels[a.fix_lbl[i]];
        if target < 0 { return false; }
        let disp = (target - (pos + 4)) as! u32;
        a.code[pos] = (disp & 255) as u8;
        a.code[pos + 1] = ((disp >> 8) & 255) as u8;
        a.code[pos + 2] = ((disp >> 16) & 255) as u8;
        a.code[pos + 3] = ((disp >> 24) & 255) as u8;
    }
    return true;
}

// Condition codes for 0x0f <cc> rel32
let X_JO: u8 = 0x80;
let X_JB: u8 = 0x82;
let X_JAE: u8 = 0x83;
let X_JE: u8 = 0x84;
let X_JNE: u8 = 0x85;
let X_JBE: u8 = 0x86;
let X_JA: u8 = 0x87;
let X_JS: u8 = 0x88;

// Labels for x86-64 trampoline
let XL_ENTRY: i64 = 0;
let XL_SLOW_DIRECT: i64 = 1;
let XL_SLOW_R89: i64 = 2;
let XL_SLOW_ALL: i64 = 3;
let XL_RET_PID: i64 = 4;
let XL_RET_TID: i64 = 5;
let XL_RET_UID: i64 = 6;
let XL_RET_EUID: i64 = 7;
let XL_RET_GID: i64 = 8;
let XL_RET_EGID: i64 = 9;
let XL_FILE_OP: i64 = 10;
let XL_FD_LOOP: i64 = 11;
let XL_FD_NEXT: i64 = 12;
let XL_FD_FOUND: i64 = 13;
let XL_NOT_LSEEK: i64 = 14;
let XL_LSEEK_NOT_SET: i64 = 15;
let XL_LSEEK_NOT_CUR: i64 = 16;
let XL_LSEEK_HAVE: i64 = 17;
let XL_READ_USE_POS: i64 = 18;
let XL_READ_HAVE_OFF: i64 = 19;
let XL_RET_ZERO: i64 = 20;
let XL_SPAN_LOOP: i64 = 21;
let XL_SPAN_NEXT: i64 = 22;
let XL_SPAN_OK: i64 = 23;
let XL_READ_DONE: i64 = 24;

fn emit_x64(out: u8[:]) -> i64 {
    var a = X64Asm {};
    // @0x000: direct entry (registers already in Linux syscall ABI)
    x_jmp(a, XL_ENTRY);
    while a.len < (ENTRY_R9_OFFSET as i64) { x_b(a, 0x90); }
    // @0x010: fast_entry_r9: load r9 from [rsp + 8] and fall through to entry
    x_bytes(a, "\x4c\x8b\x4c\x24\x08"); // mov r9, [rsp + 8]

    x_mark(a, XL_ENTRY);
    // lea rcx, [rip + (0x1000 - next_rip)] -> rcx = FAST_STATE
    x_bytes(a, "\x48\x8d\x0d");
    let lea_next = a.len + 4;
    x_u32(a, ((STATE_OFFSET as i64) - lea_next) as! u32);
    // cmp qword ptr [rcx + 0], 0; je slow_direct
    x_bytes(a, "\x48\x83\x39\x00");
    x_jcc(a, X_JE, XL_SLOW_DIRECT);

    // Pure ID syscalls (touch only rcx & rax on match; slow path keeps all regs intact)
    x_bytes(a, "\x48\x83\xf8\x27"); x_jcc(a, X_JE, XL_RET_PID);  // cmp rax, 39 (getpid)
    x_bytes(a, "\x48\x3d\xba\x00\x00\x00"); x_jcc(a, X_JE, XL_RET_TID); // cmp rax, 186 (gettid)
    x_bytes(a, "\x48\x83\xf8\x66"); x_jcc(a, X_JE, XL_RET_UID);  // cmp rax, 102 (getuid)
    x_bytes(a, "\x48\x83\xf8\x6b"); x_jcc(a, X_JE, XL_RET_EUID); // cmp rax, 107 (geteuid)
    x_bytes(a, "\x48\x83\xf8\x68"); x_jcc(a, X_JE, XL_RET_GID);  // cmp rax, 104 (getgid)
    x_bytes(a, "\x48\x83\xf8\x6c"); x_jcc(a, X_JE, XL_RET_EGID); // cmp rax, 108 (getegid)

    // File syscalls: lseek (8), read (0), pread64 (17)
    x_bytes(a, "\x48\x83\xf8\x08"); x_jcc(a, X_JE, XL_FILE_OP);  // lseek
    x_bytes(a, "\x48\x85\xc0");     x_jcc(a, X_JE, XL_FILE_OP);  // read (0)
    x_bytes(a, "\x48\x83\xf8\x11"); x_jcc(a, X_JE, XL_FILE_OP);  // pread64 (17)
    x_jmp(a, XL_SLOW_DIRECT);

    x_mark(a, XL_RET_PID);  x_bytes(a, "\x48\x8b\x41\x10\xc3"); // mov rax, [rcx+0x10]; ret
    x_mark(a, XL_RET_TID);  x_bytes(a, "\x48\x8b\x41\x18\xc3"); // mov rax, [rcx+0x18]; ret
    x_mark(a, XL_RET_UID);  x_bytes(a, "\x48\x8b\x41\x20\xc3"); // mov rax, [rcx+0x20]; ret
    x_mark(a, XL_RET_EUID); x_bytes(a, "\x48\x8b\x41\x28\xc3"); // mov rax, [rcx+0x28]; ret
    x_mark(a, XL_RET_GID);  x_bytes(a, "\x48\x8b\x41\x30\xc3"); // mov rax, [rcx+0x30]; ret
    x_mark(a, XL_RET_EGID); x_bytes(a, "\x48\x8b\x41\x38\xc3"); // mov rax, [rcx+0x38]; ret

    // File ops: save r8, r9 in O_SCRATCH ([rcx + 0x1100], [rcx + 0x1108])
    x_mark(a, XL_FILE_OP);
    x_bytes(a, "\x4c\x89\x81"); x_u32(a, 0x1100); // mov [rcx+0x1100], r8
    x_bytes(a, "\x4c\x89\x89"); x_u32(a, 0x1108); // mov [rcx+0x1108], r9

    // Lookup fd = edi in S.files[0..S.num_files-1]
    // r8 = slot (0..3), r9 = num_files, r11 = slot * 32
    x_bytes(a, "\x4c\x8b\x49\x40"); // mov r9, [rcx + 0x40] (num_files)
    x_bytes(a, "\x45\x31\xc0");     // xor r8d, r8d
    x_mark(a, XL_FD_LOOP);
    x_bytes(a, "\x4d\x39\xc8");     // cmp r8, r9
    x_jcc(a, X_JAE, XL_SLOW_R89);
    x_bytes(a, "\x4d\x89\xc3");     // mov r11, r8
    x_bytes(a, "\x49\xc1\xe3\x05"); // shl r11, 5
    // cmp dword ptr [rcx + r11 + 0x50], edi (valid fds are 0..255 so 32-bit exact match)
    x_bytes(a, "\x42\x39\x7c\x19\x50");
    x_jcc(a, X_JE, XL_FD_FOUND);
    x_mark(a, XL_FD_NEXT);
    x_bytes(a, "\x49\xff\xc0");     // inc r8
    x_jmp(a, XL_FD_LOOP);

    x_mark(a, XL_FD_FOUND);
    // Found slot r8, r11 = slot * 32
    x_bytes(a, "\x48\x83\xf8\x08"); // cmp rax, 8 (lseek)
    x_jcc(a, X_JNE, XL_NOT_LSEEK);

    // --- SYS_LSEEK(fd=rdi, delta=rsi, whence=edx) ---
    x_bytes(a, "\x85\xd2"); // test edx, edx
    x_jcc(a, X_JNE, XL_LSEEK_NOT_SET);
    x_bytes(a, "\x45\x31\xc9"); // xor r9d, r9d (base = 0)
    x_jmp(a, XL_LSEEK_HAVE);

    x_mark(a, XL_LSEEK_NOT_SET);
    x_bytes(a, "\x83\xfa\x01"); // cmp edx, 1 (SEEK_CUR)
    x_jcc(a, X_JNE, XL_LSEEK_NOT_CUR);
    // mov r9, [rcx + r8*8 + 0x1000]
    x_bytes(a, "\x4e\x8b\x8c\xc1"); x_u32(a, 0x1000);
    x_jmp(a, XL_LSEEK_HAVE);

    x_mark(a, XL_LSEEK_NOT_CUR);
    x_bytes(a, "\x83\xfa\x02"); // cmp edx, 2 (SEEK_END)
    x_jcc(a, X_JNE, XL_SLOW_R89);
    // mov r9, [rcx + r11 + 0x60] (files[slot].size)
    x_bytes(a, "\x4e\x8b\x4c\x19\x60");

    x_mark(a, XL_LSEEK_HAVE);
    x_bytes(a, "\x49\x01\xf1"); // add r9, rsi
    x_jcc(a, X_JO, XL_SLOW_R89);
    x_jcc(a, X_JS, XL_SLOW_R89);
    // mov [rcx + r8*8 + 0x1000], r9 (O.pos[slot])
    x_bytes(a, "\x4e\x89\x8c\xc1"); x_u32(a, 0x1000);
    // mov qword ptr [rcx + r8*8 + 0x1020], 1 (O.dirty[slot])
    x_bytes(a, "\x4a\xc7\x84\xc1"); x_u32(a, 0x1020); x_u32(a, 1);
    x_bytes(a, "\x4c\x89\xc8\xc3"); // mov rax, r9; ret

    // --- SYS_READ(0) / SYS_PREAD64(17): fd=rdi, buf=rsi, count=rdx, [off=r10] ---
    x_mark(a, XL_NOT_LSEEK);
    x_bytes(a, "\x48\x85\xc0"); // test rax, rax (0 = read)
    x_jcc(a, X_JE, XL_READ_USE_POS);
    x_bytes(a, "\x4d\x89\xd1"); // mov r9, r10 (pread64 offset)
    x_jmp(a, XL_READ_HAVE_OFF);

    x_mark(a, XL_READ_USE_POS);
    x_bytes(a, "\x4e\x8b\x8c\xc1"); x_u32(a, 0x1000); // mov r9, [rcx + r8*8 + 0x1000]

    x_mark(a, XL_READ_HAVE_OFF);
    x_bytes(a, "\x4d\x85\xc9"); // test r9, r9
    x_jcc(a, X_JS, XL_SLOW_R89); // negative offset -> -EINVAL via parent
    x_bytes(a, "\x48\x81\xfa"); x_u32(a, MAX_IO as u32); // cmp rdx, 65536
    x_jcc(a, X_JA, XL_SLOW_R89);
    // cmp r9, [rcx + r11 + 0x60] (off >= size -> EOF = 0)
    x_bytes(a, "\x4e\x3b\x4c\x19\x60");
    x_jcc(a, X_JAE, XL_RET_ZERO);
    x_bytes(a, "\x48\x85\xd2"); // test rdx, rdx (count == 0 -> 0)
    x_jcc(a, X_JE, XL_RET_ZERO);

    // Save rdi, rsi, rdx, r10, rax to O_SCRATCH[2..6] ([rcx + 0x1110..0x1130])
    x_bytes(a, "\x48\x89\xb9"); x_u32(a, 0x1110); // mov [rcx+0x1110], rdi
    x_bytes(a, "\x48\x89\xb1"); x_u32(a, 0x1118); // mov [rcx+0x1118], rsi
    x_bytes(a, "\x48\x89\x91"); x_u32(a, 0x1120); // mov [rcx+0x1120], rdx
    x_bytes(a, "\x4c\x89\x91"); x_u32(a, 0x1128); // mov [rcx+0x1128], r10
    x_bytes(a, "\x48\x89\x81"); x_u32(a, 0x1130); // mov [rcx+0x1130], rax

    // r10 = avail = min(count=rdx, size - off)
    x_bytes(a, "\x4e\x8b\x54\x19\x60"); // mov r10, [rcx + r11 + 0x60]
    x_bytes(a, "\x4d\x29\xca");         // sub r10, r9
    x_bytes(a, "\x49\x39\xd2");         // cmp r10, rdx
    x_bytes(a, "\x4c\x0f\x47\xd2");     // cmova r10, rdx

    // Verify [rsi, rsi + r10) is inside one writable span S.spans[0..S.num_spans-1]
    x_bytes(a, "\x48\x89\xf2"); // mov rdx, rsi
    x_bytes(a, "\x4c\x01\xd2"); // add rdx, r10
    x_jcc(a, X_JB, XL_SLOW_ALL); // unsigned carry/wraparound -> slow path
    x_bytes(a, "\x48\x8b\x41\x48"); // mov rax, [rcx + 0x48] (num_spans)
    x_bytes(a, "\x48\xc1\xe0\x04"); // shl rax, 4 (num_spans * 16)
    x_bytes(a, "\x31\xff");         // xor edi, edi (offset = 0)
    x_mark(a, XL_SPAN_LOOP);
    x_bytes(a, "\x48\x39\xc7");     // cmp rdi, rax
    x_jcc(a, X_JAE, XL_SLOW_ALL);
    // cmp rsi, [rcx + rdi + 0xd0]
    x_bytes(a, "\x48\x3b\xb4\x39"); x_u32(a, S_SPANS as u32);
    x_jcc(a, X_JB, XL_SPAN_NEXT);
    // cmp rdx, [rcx + rdi + 0xd8]
    x_bytes(a, "\x48\x3b\x94\x39"); x_u32(a, (S_SPANS + 8) as u32);
    x_jcc(a, X_JBE, XL_SPAN_OK);
    x_mark(a, XL_SPAN_NEXT);
    x_bytes(a, "\x48\x83\xc7\x10"); // add rdi, 16
    x_jmp(a, XL_SPAN_LOOP);

    x_mark(a, XL_SPAN_OK);
    // src = S.snapshot_base + S.files[slot].data_start + off
    x_bytes(a, "\x48\x8b\x41\x08"); // mov rax, [rcx + 0x08]
    x_bytes(a, "\x48\x85\xc0");     // test rax, rax
    x_jcc(a, X_JE, XL_SLOW_ALL);
    x_bytes(a, "\x4a\x03\x44\x19\x58"); // add rax, [rcx + r11 + 0x58] (data_start)
    x_bytes(a, "\x4c\x01\xc8");         // add rax, r9 (off)
    x_bytes(a, "\x48\x89\xf7");         // mov rdi, rsi (dst = buf)
    x_bytes(a, "\x48\x89\xc6");         // mov rsi, rax (src)
    x_bytes(a, "\x49\x89\xcb");         // mov r11, rcx (save S in r11)
    x_bytes(a, "\x4c\x89\xd1");         // mov rcx, r10 (count = avail)
    x_bytes(a, "\xfc\xf3\xa4");         // cld; rep movsb
    x_bytes(a, "\x4c\x89\xd9");         // mov rcx, r11 (restore S)

    // If original syscall was SYS_READ (0), advance O.pos[slot] and mark dirty
    x_bytes(a, "\x48\x83\xb9"); x_u32(a, 0x1130); x_b(a, 0); // cmp qword ptr [rcx+0x1130], 0
    x_jcc(a, X_JNE, XL_READ_DONE);
    x_bytes(a, "\x4d\x01\xd1"); // add r9, r10
    x_bytes(a, "\x4e\x89\x8c\xc1"); x_u32(a, 0x1000); // mov [rcx+r8*8+0x1000], r9
    x_bytes(a, "\x4a\xc7\x84\xc1"); x_u32(a, 0x1020); x_u32(a, 1); // mov qword ptr [rcx+r8*8+0x1020], 1
    x_mark(a, XL_READ_DONE);
    x_bytes(a, "\x4c\x89\xd0\xc3"); // mov rax, r10; ret

    x_mark(a, XL_RET_ZERO);
    x_bytes(a, "\x31\xc0\xc3"); // xor eax, eax; ret

    x_mark(a, XL_SLOW_ALL);
    x_bytes(a, "\x48\x8b\xb9"); x_u32(a, 0x1110); // mov rdi, [rcx+0x1110]
    x_bytes(a, "\x48\x8b\xb1"); x_u32(a, 0x1118); // mov rsi, [rcx+0x1118]
    x_bytes(a, "\x48\x8b\x91"); x_u32(a, 0x1120); // mov rdx, [rcx+0x1120]
    x_bytes(a, "\x4c\x8b\x91"); x_u32(a, 0x1128); // mov r10, [rcx+0x1128]
    x_bytes(a, "\x48\x8b\x81"); x_u32(a, 0x1130); // mov rax, [rcx+0x1130]
    x_mark(a, XL_SLOW_R89);
    x_bytes(a, "\x4c\x8b\x81"); x_u32(a, 0x1100); // mov r8, [rcx+0x1100]
    x_bytes(a, "\x4c\x8b\x89"); x_u32(a, 0x1108); // mov r9, [rcx+0x1108]
    x_mark(a, XL_SLOW_DIRECT);
    x_bytes(a, "\x0f\x05\xc3"); // syscall; ret

    if !x_resolve(a) || a.len > out.len { return -1; }
    for i in a.len { out[i] = a.code[i]; }
    return a.len;
}

// ---------- AArch64 Machine Code Emitter ----------

struct Arm64Asm {
    words: u32[256] = [0; 256],
    len: i64 = 0,
    labels: i64[32] = [-1; 32],
    fix_pos: i64[64] = [0; 64],
    fix_lbl: i64[64] = [0; 64],
    fix_kind: i64[64] = [0; 64], // 0 = b (imm26), 1 = b.cond/cbz (imm19), 2 = tbnz (imm14)
    fixes: i64 = 0,
}

fn a_w(a: Arm64Asm&, inst: u32) { a.words[a.len] = inst; a.len += 1; }
fn a_mark(a: Arm64Asm&, label: i64) { a.labels[label] = a.len; }
fn a_fix(a: Arm64Asm&, inst: u32, kind: i64, label: i64) {
    a.fix_pos[a.fixes] = a.len;
    a.fix_lbl[a.fixes] = label;
    a.fix_kind[a.fixes] = kind;
    a.fixes += 1;
    a_w(a, inst);
}
fn a_b(a: Arm64Asm&, label: i64) { a_fix(a, 0x14000000, 0, label); }
fn a_bcond(a: Arm64Asm&, cond: u32, label: i64) { a_fix(a, 0x54000000 | cond, 1, label); }
fn a_cbz(a: Arm64Asm&, reg: u32, label: i64) { a_fix(a, 0xb4000000 | reg, 1, label); }
fn a_tbnz63(a: Arm64Asm&, reg: u32, label: i64) { a_fix(a, 0xb7f80000 | reg, 2, label); }

fn a_ldr64(a: Arm64Asm&, rt: u32, rn: u32, off: u32) { a_w(a, 0xf9400000 | ((off / 8) << 10) | (rn << 5) | rt); }
fn a_ldr32(a: Arm64Asm&, rt: u32, rn: u32, off: u32) { a_w(a, 0xb9400000 | ((off / 4) << 10) | (rn << 5) | rt); }
fn a_ldr64_idx(a: Arm64Asm&, rt: u32, rn: u32, rm: u32) { a_w(a, 0xf8607800 | (rm << 16) | (rn << 5) | rt); }
fn a_str64_idx(a: Arm64Asm&, rt: u32, rn: u32, rm: u32) { a_w(a, 0xf8207800 | (rm << 16) | (rn << 5) | rt); }
fn a_add_imm(a: Arm64Asm&, rd: u32, rn: u32, imm: u32) { a_w(a, 0x91000000 | (imm << 10) | (rn << 5) | rd); }
fn a_sub_imm(a: Arm64Asm&, rd: u32, rn: u32, imm: u32) { a_w(a, 0xd1000000 | (imm << 10) | (rn << 5) | rd); }
fn a_cmp_imm(a: Arm64Asm&, rn: u32, imm: u32) { a_w(a, 0xf100001f | (imm << 10) | (rn << 5)); }
fn a_cmp32_imm(a: Arm64Asm&, rn: u32, imm: u32) { a_w(a, 0x7100001f | (imm << 10) | (rn << 5)); }
fn a_add(a: Arm64Asm&, rd: u32, rn: u32, rm: u32) { a_w(a, 0x8b000000 | (rm << 16) | (rn << 5) | rd); }
fn a_adds(a: Arm64Asm&, rd: u32, rn: u32, rm: u32) { a_w(a, 0xab000000 | (rm << 16) | (rn << 5) | rd); }
fn a_sub(a: Arm64Asm&, rd: u32, rn: u32, rm: u32) { a_w(a, 0xcb000000 | (rm << 16) | (rn << 5) | rd); }
fn a_cmp(a: Arm64Asm&, rn: u32, rm: u32) { a_w(a, 0xeb00001f | (rm << 16) | (rn << 5)); }
fn a_cmp32(a: Arm64Asm&, rn: u32, rm: u32) { a_w(a, 0x6b00001f | (rm << 16) | (rn << 5)); }
fn a_mov(a: Arm64Asm&, rd: u32, rm: u32) { a_w(a, 0xaa0003e0 | (rm << 16) | rd); }
fn a_movz(a: Arm64Asm&, rd: u32, imm16: u32, hw: u32 = 0) { a_w(a, 0xd2800000 | (hw << 21) | (imm16 << 5) | rd); }
fn a_csel(a: Arm64Asm&, rd: u32, rn: u32, rm: u32, cond: u32) { a_w(a, 0x9a800000 | (rm << 16) | (cond << 12) | (rn << 5) | rd); }

fn a_resolve(a: Arm64Asm&) -> bool {
    for i in a.fixes {
        let pos = a.fix_pos[i];
        let target = a.labels[a.fix_lbl[i]];
        if target < 0 { return false; }
        let delta = target - pos;
        let kind = a.fix_kind[i];
        if kind == 0 {
            a.words[pos] |= (delta as! u32) & 0x03ffffff;
        } else if kind == 1 {
            a.words[pos] |= ((delta as! u32) & 0x7ffff) << 5;
        } else {
            a.words[pos] |= ((delta as! u32) & 0x3fff) << 5;
        }
    }
    return true;
}

let AC_EQ: u32 = 0;
let AC_NE: u32 = 1;
let AC_CS: u32 = 2; // HS / unsigned >= / carry set
let AC_LO: u32 = 3; // CC / unsigned <
let AC_MI: u32 = 4; // negative
let AC_VS: u32 = 6; // signed overflow
let AC_HI: u32 = 8; // unsigned >
let AC_LS: u32 = 9; // unsigned <=

let AL_SLOW: i64 = 0;
let AL_RET_PID: i64 = 1;
let AL_RET_TID: i64 = 2;
let AL_RET_UID: i64 = 3;
let AL_RET_EUID: i64 = 4;
let AL_RET_GID: i64 = 5;
let AL_RET_EGID: i64 = 6;
let AL_FILE_OP: i64 = 7;
let AL_FD_LOOP: i64 = 8;
let AL_FD_FOUND: i64 = 9;
let AL_NOT_LSEEK: i64 = 10;
let AL_LSEEK_NOT_SET: i64 = 11;
let AL_LSEEK_NOT_CUR: i64 = 12;
let AL_LSEEK_HAVE: i64 = 13;
let AL_READ_USE_POS: i64 = 14;
let AL_READ_HAVE_OFF: i64 = 15;
let AL_RET_ZERO: i64 = 16;
let AL_SPAN_LOOP: i64 = 17;
let AL_SPAN_NEXT: i64 = 18;
let AL_SPAN_OK: i64 = 19;
let AL_COPY8: i64 = 20;
let AL_COPY1: i64 = 21;
let AL_COPY_DONE: i64 = 22;
let AL_READ_DONE: i64 = 23;

fn emit_arm64(out: u8[:]) -> i64 {
    var a = Arm64Asm {};
    // Only uses x9..x17 before slow-path decisions; x0..x5, x8, x19..x30, sp stay untouched!
    a_w(a, 0xb0000010); // adrp x16, +0x1000 (FAST_STATE)
    a_w(a, 0x91400611); // add x17, x16, #0x1000 (FAST_OFFSETS)
    a_ldr64(a, 9, 16, S_ENABLED as u32);
    a_cbz(a, 9, AL_SLOW);

    // Pure ID syscalls (aarch64 numbers)
    a_cmp_imm(a, 8, 172); a_bcond(a, AC_EQ, AL_RET_PID);  // getpid
    a_cmp_imm(a, 8, 178); a_bcond(a, AC_EQ, AL_RET_TID);  // gettid
    a_cmp_imm(a, 8, 174); a_bcond(a, AC_EQ, AL_RET_UID);  // getuid
    a_cmp_imm(a, 8, 175); a_bcond(a, AC_EQ, AL_RET_EUID); // geteuid
    a_cmp_imm(a, 8, 176); a_bcond(a, AC_EQ, AL_RET_GID);  // getgid
    a_cmp_imm(a, 8, 177); a_bcond(a, AC_EQ, AL_RET_EGID); // getegid

    // File syscalls: lseek (62), read (63), pread64 (67)
    a_cmp_imm(a, 8, 62); a_bcond(a, AC_EQ, AL_FILE_OP);
    a_cmp_imm(a, 8, 63); a_bcond(a, AC_EQ, AL_FILE_OP);
    a_cmp_imm(a, 8, 67); a_bcond(a, AC_EQ, AL_FILE_OP);
    a_b(a, AL_SLOW);

    a_mark(a, AL_RET_PID);  a_ldr64(a, 0, 16, 0x10); a_w(a, ARM64_RET);
    a_mark(a, AL_RET_TID);  a_ldr64(a, 0, 16, 0x18); a_w(a, ARM64_RET);
    a_mark(a, AL_RET_UID);  a_ldr64(a, 0, 16, 0x20); a_w(a, ARM64_RET);
    a_mark(a, AL_RET_EUID); a_ldr64(a, 0, 16, 0x28); a_w(a, ARM64_RET);
    a_mark(a, AL_RET_GID);  a_ldr64(a, 0, 16, 0x30); a_w(a, ARM64_RET);
    a_mark(a, AL_RET_EGID); a_ldr64(a, 0, 16, 0x38); a_w(a, ARM64_RET);

    // Lookup fd = w0 in S.files[0..S.num_files-1]
    // x9 = slot, x10 = num_files, x11 = &S.files[slot]
    a_mark(a, AL_FILE_OP);
    a_ldr64(a, 10, 16, S_NUM_FILES as u32);
    a_movz(a, 9, 0);
    a_add_imm(a, 11, 16, S_FILES as u32);
    a_mark(a, AL_FD_LOOP);
    a_cmp(a, 9, 10);
    a_bcond(a, AC_CS, AL_SLOW);
    a_ldr32(a, 12, 11, 0);
    a_cmp32(a, 12, 0);
    a_bcond(a, AC_EQ, AL_FD_FOUND);
    a_add_imm(a, 9, 9, 1);
    a_add_imm(a, 11, 11, 32);
    a_b(a, AL_FD_LOOP);

    a_mark(a, AL_FD_FOUND);
    a_cmp_imm(a, 8, 62); // lseek
    a_bcond(a, AC_NE, AL_NOT_LSEEK);

    // --- SYS_LSEEK(fd=x0, delta=x1, whence=w2) ---
    a_cmp32_imm(a, 2, 0);
    a_bcond(a, AC_NE, AL_LSEEK_NOT_SET);
    a_movz(a, 12, 0);
    a_b(a, AL_LSEEK_HAVE);

    a_mark(a, AL_LSEEK_NOT_SET);
    a_cmp32_imm(a, 2, 1);
    a_bcond(a, AC_NE, AL_LSEEK_NOT_CUR);
    a_ldr64_idx(a, 12, 17, 9); // O.pos[slot]
    a_b(a, AL_LSEEK_HAVE);

    a_mark(a, AL_LSEEK_NOT_CUR);
    a_cmp32_imm(a, 2, 2);
    a_bcond(a, AC_NE, AL_SLOW);
    a_ldr64(a, 12, 11, 16); // files[slot].size

    a_mark(a, AL_LSEEK_HAVE);
    a_adds(a, 12, 12, 1); // base + delta
    a_bcond(a, AC_VS, AL_SLOW);
    a_bcond(a, AC_MI, AL_SLOW);
    a_str64_idx(a, 12, 17, 9);          // O.pos[slot] = new_pos
    a_add_imm(a, 13, 17, O_DIRTY as u32);
    a_movz(a, 14, 1);
    a_str64_idx(a, 14, 13, 9);          // O.dirty[slot] = 1
    a_mov(a, 0, 12);
    a_w(a, ARM64_RET);

    // --- SYS_READ(63) / SYS_PREAD64(67): fd=x0, buf=x1, count=x2, [off=x3] ---
    a_mark(a, AL_NOT_LSEEK);
    a_cmp_imm(a, 8, 63);
    a_bcond(a, AC_EQ, AL_READ_USE_POS);
    a_mov(a, 12, 3); // pread64 offset = x3
    a_b(a, AL_READ_HAVE_OFF);

    a_mark(a, AL_READ_USE_POS);
    a_ldr64_idx(a, 12, 17, 9); // O.pos[slot]

    a_mark(a, AL_READ_HAVE_OFF);
    a_tbnz63(a, 12, AL_SLOW);
    a_movz(a, 13, 1, 1); // x13 = 0x10000 = 65536
    a_cmp(a, 2, 13);
    a_bcond(a, AC_HI, AL_SLOW);
    a_ldr64(a, 13, 11, 16); // file_size
    a_cmp(a, 12, 13);
    a_bcond(a, AC_CS, AL_RET_ZERO);
    a_cbz(a, 2, AL_RET_ZERO);

    // x13 = avail = min(count=x2, file_size - off)
    a_sub(a, 13, 13, 12);
    a_cmp(a, 2, 13);
    a_csel(a, 13, 2, 13, AC_LO);

    // Verify [x1, x1 + x13) inside one writable span S.spans[0..S.num_spans-1]
    a_adds(a, 14, 1, 13); // x14 = buf_end
    a_bcond(a, AC_CS, AL_SLOW);
    a_ldr64(a, 15, 16, S_NUM_SPANS as u32);
    a_add_imm(a, 10, 16, S_SPANS as u32);
    a_mark(a, AL_SPAN_LOOP);
    a_cbz(a, 15, AL_SLOW);
    a_ldr64(a, 11, 10, 0); // start (temporarily re-use x11? NO! keep x11 = &files[slot]! Wait: save or recompute!)
    // Use x14/x15 carefully — we can reload x11 or check with scratch! Better: recompute &files[slot] OR don't clobber x11!
    // Wait: x11 is not needed inside the span loop; reload after! No, wait: let's check what regs are free here:
    // Live: x0,x1,x2,x3,x8 (in case slow), x9 (slot), x12 (off), x13 (avail), x14 (buf_end), x16 (S), x17 (O).
    // Only x10, x11, x15 are loop temps! So reload x11 after span_ok via: add x11, x16, #S_FILES; add x11, x11, x9, lsl #5!
    a_cmp(a, 1, 11);
    a_bcond(a, AC_LO, AL_SPAN_NEXT);
    a_ldr64(a, 11, 10, 8); // limit
    a_cmp(a, 14, 11);
    a_bcond(a, AC_LS, AL_SPAN_OK);
    a_mark(a, AL_SPAN_NEXT);
    a_add_imm(a, 10, 10, 16);
    a_sub_imm(a, 15, 15, 1);
    a_b(a, AL_SPAN_LOOP);

    a_mark(a, AL_SPAN_OK);
    a_ldr64(a, 10, 16, S_SNAPSHOT as u32);
    a_cbz(a, 10, AL_SLOW);
    // Recompute x11 = S + S_FILES + (slot << 5)
    a_add_imm(a, 11, 16, S_FILES as u32);
    a_w(a, 0x8b09156b); // add x11, x11, x9, lsl #5
    a_ldr64(a, 14, 11, 8); // data_start
    a_add(a, 10, 10, 14);
    a_add(a, 10, 10, 12);  // x10 = src
    a_mov(a, 14, 1);       // x14 = dst
    a_mov(a, 15, 13);      // x15 = remaining

    // Past all slow-path branches: x0 is now safe as copy temp
    a_mark(a, AL_COPY8);
    a_cmp_imm(a, 15, 8);
    a_bcond(a, AC_LO, AL_COPY1);
    a_w(a, 0xf8408540); // ldr x0, [x10], #8
    a_w(a, 0xf80085c0); // str x0, [x14], #8
    a_sub_imm(a, 15, 15, 8);
    a_b(a, AL_COPY8);

    a_mark(a, AL_COPY1);
    a_cbz(a, 15, AL_COPY_DONE);
    a_w(a, 0x38401540); // ldrb w0, [x10], #1
    a_w(a, 0x380015c0); // strb w0, [x14], #1
    a_sub_imm(a, 15, 15, 1);
    a_b(a, AL_COPY1);

    a_mark(a, AL_COPY_DONE);
    a_cmp_imm(a, 8, 63); // SYS_READ?
    a_bcond(a, AC_NE, AL_READ_DONE);
    a_add(a, 12, 12, 13);
    a_str64_idx(a, 12, 17, 9); // O.pos[slot] = off + avail
    a_add_imm(a, 14, 17, O_DIRTY as u32);
    a_movz(a, 15, 1);
    a_str64_idx(a, 15, 14, 9); // O.dirty[slot] = 1
    a_mark(a, AL_READ_DONE);
    a_mov(a, 0, 13);
    a_w(a, ARM64_RET);

    a_mark(a, AL_RET_ZERO);
    a_movz(a, 0, 0);
    a_w(a, ARM64_RET);

    a_mark(a, AL_SLOW);
    a_w(a, ARM64_SVC0);
    a_w(a, ARM64_RET);

    let bytes = a.len * 4;
    if !a_resolve(a) || bytes > out.len { return -1; }
    for i in a.len {
        let w = a.words[i];
        out[i * 4] = (w & 255) as u8;
        out[i * 4 + 1] = ((w >> 8) & 255) as u8;
        out[i * 4 + 2] = ((w >> 16) & 255) as u8;
        out[i * 4 + 3] = ((w >> 24) & 255) as u8;
    }
    return bytes;
}

// ---------- Executable Tail-Call Patchers (strictly W^X: run before mprotect RX) ----------

fn patch_x64(code: u8[:], base_va: u64, fast_base: u64) -> i64 {
    if fast_base == 0 || code.len < 8 { return 0; }
    let target_r9 = fast_base + ENTRY_R9_OFFSET;
    var patched: i64 = 0;
    var i: i64 = 0;
    while i <= code.len - 8 {
        // Replace `mov r9, [rsp+8]` before `syscall; ret` (knix_linux_syscall / musl __syscall)
        // with `jmp rel32` to fast_entry_r9, leaving `syscall; ret` intact at its original VA.
        if code[i] == 0x4c && code[i + 1] == 0x8b && code[i + 2] == 0x4c && code[i + 3] == 0x24 &&
           code[i + 4] == 0x08 && code[i + 5] == 0x0f && code[i + 6] == 0x05 && code[i + 7] == 0xc3 {
            let next_ip = base_va + (i as u64) + 5;
            let delta = (target_r9 as! i64) - (next_ip as! i64);
            if delta >= -0x7fffffff && delta <= 0x7fffffff {
                let rel = delta as! u32;
                code[i] = 0xe9;
                code[i + 1] = (rel & 255) as u8;
                code[i + 2] = ((rel >> 8) & 255) as u8;
                code[i + 3] = ((rel >> 16) & 255) as u8;
                code[i + 4] = ((rel >> 24) & 255) as u8;
                patched += 1;
                i += 8;
                continue;
            }
        }
        i += 1;
    }
    return patched;
}

fn patch_arm64(code: u8[:], base_va: u64, fast_base: u64) -> i64 {
    if fast_base == 0 || code.len < 8 || (base_va & 3) != 0 { return 0; }
    let target = fast_base + ENTRY_OFFSET;
    var patched: i64 = 0;
    var i: i64 = 0;
    while i <= code.len - 8 {
        let w0 = code[i] | ((code[i + 1] as u32) << 8) |
                 ((code[i + 2] as u32) << 16) | ((code[i + 3] as u32) << 24);
        let w1 = code[i + 4] | ((code[i + 5] as u32) << 8) |
                 ((code[i + 6] as u32) << 16) | ((code[i + 7] as u32) << 24);
        // Replace `svc #0` followed by `ret` with `b fast_entry` (4 bytes; leaves `ret` untouched!).
        if w0 == ARM64_SVC0 && w1 == ARM64_RET {
            let pc = base_va + (i as u64);
            let delta = ((target as! i64) - (pc as! i64)) / 4;
            if delta >= -0x01ffffff && delta <= 0x01ffffff {
                let inst: u32 = 0x14000000 | ((delta as! u32) & 0x03ffffff);
                code[i] = (inst & 255) as u8;
                code[i + 1] = ((inst >> 8) & 255) as u8;
                code[i + 2] = ((inst >> 16) & 255) as u8;
                code[i + 3] = ((inst >> 24) & 255) as u8;
                patched += 1;
                i += 8;
                continue;
            }
        }
        i += 4;
    }
    return patched;
}
