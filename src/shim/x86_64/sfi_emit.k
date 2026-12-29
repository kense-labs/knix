import domain.execution.address_space;
import shim.x86_64.code_map;
import shim.x86_64.user_mode;

namespace knix_x64_sfi;

// Binary-compatible with Win64 CONTEXT at offsets 52, 68, 120, 280, and 416.
let FRAME_SIZE: u64 = 768;
let OFF_GUEST_RSP: u8 = 0x00;
let OFF_FS_BASE: u8 = 0x08;
let OFF_STACK_BASE: u8 = 0x10;
let OFF_STACK_LEN: u8 = 0x18;
let OFF_ARENA_START: u8 = 0x20;
let OFF_ARENA_LEN: u8 = 0x28;
let OFF_MXCSR: u64 = 52;
let OFF_IMG0_START: u8 = 0x38;
let OFF_EFLAGS: u64 = 68;
let OFF_IMG0_LEN: u8 = 0x48;
let OFF_IMG1_START: u8 = 0x50;
let OFF_IMG1_LEN: u8 = 0x58;
let OFF_SLICE_BUDGET: u8 = 0x60;
let OFF_EXIT_STUB: u8 = 0x68;
let OFF_SAVE_SCRATCH: u8 = 0x70;
let OFF_REGS: u64 = 120;
let OFF_HOST_TARGET: u32 = 0x100;
let OFF_SAVE_SCRATCH2: u32 = 0x108;
let OFF_STEP_FN: u32 = 0x110;
let OFF_SAVED_MXCSR: u64 = 280;
let OFF_EXIT_REASON: u32 = 0x120;
let OFF_EXIT_GUEST_IP: u32 = 0x128;
let OFF_EXIT_TARGET: u32 = 0x130;
let OFF_CODE_TABLE: u32 = 0x138;
let OFF_EXIT_PATCH: u32 = 0x140;
// Only used with a relocated main image on Darwin x86-64.
let OFF_IMG0_BIAS: u32 = 0x148;
let OFF_XMM: u64 = 416;

let EXIT_INIT: u64 = 0;
let EXIT_SYSCALL: u64 = 1;
let EXIT_FALLBACK: u64 = 2;
let EXIT_INDIRECT: u64 = 3;
let EXIT_YIELD: u64 = 4;
let EXIT_HW_FAULT: u64 = 5;
let EXIT_OOB_FAULT: u64 = 6;
let EXIT_BLOCK_MISS: u64 = 7;

let CODE_TABLE_ENTRIES: i64 = 4096;
let CODE_TABLE_MASK: u32 = 4095;
let MAX_BLOCK_INSNS: i64 = 64;
let NO_SPILL: u8 = 255;

struct TrapSite {
    host_offset: u32 = 0,
    guest_ip: u64 = 0,
    spilled_reg: u8 = NO_SPILL,
    spilled_reg2: u8 = NO_SPILL,
}

struct ColdWindowCheck {
    jump_pos: i64 = 0,
    resume_pos: i64 = 0,
    addr_reg: u8 = 11,
    width: u64 = 8,
    guest_ip: u64 = 0,
    flags_live: bool = false,
    keep_ea: bool = false,
}

struct PendingBranch {
    jump_pos: i64 = 0,
    target_ip: u64 = 0,
    guest_ip: u64 = 0,
    backward: bool = false,
    is_jcc: bool = false,
    condition: u8 = 0,
    flags_live: bool = false,
}

root struct BlockResult {
    code: u8[>..] = [],
    traps: TrapSite[>..] = [],
    entries_guest: u64[>..] = [],
    entries_host: u32[>..] = [],
    patch_offsets: u32[>..] = [],
    patch_targets: u64[>..] = [],
    ok: bool = false,
}

fn reset_result(result: BlockResult&) {
    result.code.clear();
    result.traps.clear();
    result.entries_guest.clear();
    result.entries_host.clear();
    result.patch_offsets.clear();
    result.patch_targets.clear();
    result.ok = false;
}

fn push_u32(out: u8[>..]&, value: u32) {
    out.push((value & 255) as u8);
    out.push(((value >> 8) & 255) as u8);
    out.push(((value >> 16) & 255) as u8);
    out.push(((value >> 24) & 255) as u8);
}

fn push_u64(out: u8[>..]&, value: u64) {
    push_u32(out, (value & 0xffffffff) as u32);
    push_u32(out, (value >> 32) as u32);
}

fn patch_u32(out: u8[>..]&, pos: i64, value: u32) {
    out[pos] = (value & 255) as u8;
    out[pos + 1] = ((value >> 8) & 255) as u8;
    out[pos + 2] = ((value >> 16) & 255) as u8;
    out[pos + 3] = ((value >> 24) & 255) as u8;
}

fn patch_rel(out: u8[>..]&, pos: i64, target: i64) {
    patch_u32(out, pos, (target - (pos + 4)) as! u32);
}

fn rex(w: bool, r: bool, x: bool, b: bool) -> u8 {
    return (0x40 | (if w { 8 } else { 0 }) | (if r { 4 } else { 0 }) |
            (if x { 2 } else { 0 }) | (if b { 1 } else { 0 })) as u8;
}

fn modrm(mod_bits: u8, reg: u8, rm: u8) -> u8 {
    return ((mod_bits & 3) << 6) | ((reg & 7) << 3) | (rm & 7);
}

fn sib(scale_bits: u8, index: u8, base: u8) -> u8 {
    return ((scale_bits & 3) << 6) | ((index & 7) << 3) | (base & 7);
}

fn scale_code(scale: u64) -> u8 {
    if scale == 2 { return 1; }
    if scale == 4 { return 2; }
    if scale == 8 { return 3; }
    return 0;
}

fn emit_mov_r64_rsp8(out: u8[>..]&, dst: u8, disp: u8) {
    out.append([rex(true, dst >= 8, false, false), 0x8b, modrm(1, dst, 4), 0x24, disp]);
}

fn emit_mov_rsp8_r64(out: u8[>..]&, disp: u8, src: u8) {
    out.append([rex(true, src >= 8, false, false), 0x89, modrm(1, src, 4), 0x24, disp]);
}

fn emit_mov_r64_rsp32(out: u8[>..]&, dst: u8, disp: u32) {
    out.append([rex(true, dst >= 8, false, false), 0x8b, modrm(2, dst, 4), 0x24]);
    push_u32(out, disp);
}

fn emit_mov_rsp32_r64(out: u8[>..]&, disp: u32, src: u8) {
    out.append([rex(true, src >= 8, false, false), 0x89, modrm(2, src, 4), 0x24]);
    push_u32(out, disp);
}

fn emit_mov_rsp32_u64(out: u8[>..]&, disp: u32, value: u64) {
    out.append([0xc7, modrm(2, 0, 4), 0x24]);
    push_u32(out, disp);
    push_u32(out, (value & 0xffffffff) as u32);
    out.append([0xc7, modrm(2, 0, 4), 0x24]);
    push_u32(out, disp + 4);
    push_u32(out, (value >> 32) as u32);
}

fn emit_mov_r64_r64(out: u8[>..]&, dst: u8, src: u8) {
    out.append([rex(true, src >= 8, false, dst >= 8), 0x89, modrm(3, src, dst)]);
}

fn emit_mov_r32_r32(out: u8[>..]&, dst: u8, src: u8) {
    if src >= 8 || dst >= 8 { out.push(rex(false, src >= 8, false, dst >= 8)); }
    out.append([0x89, modrm(3, src, dst)]);
}

fn emit_movabs(out: u8[>..]&, dst: u8, value: u64) {
    out.append([rex(true, false, false, dst >= 8), 0xb8 + (dst & 7)]);
    push_u64(out, value);
}

fn emit_alu_r64_rsp8(out: u8[>..]&, opcode: u8, reg: u8, disp: u8) {
    out.append([rex(true, reg >= 8, false, false), opcode, modrm(1, reg, 4), 0x24, disp]);
}

fn emit_add_r64_imm8(out: u8[>..]&, reg: u8, imm: u8) {
    out.append([rex(true, false, false, reg >= 8), 0x83, modrm(3, 0, reg), imm]);
}

fn emit_sub_r64_imm8(out: u8[>..]&, reg: u8, imm: u8) {
    out.append([rex(true, false, false, reg >= 8), 0x83, modrm(3, 5, reg), imm]);
}

fn emit_lea_base_disp(out: u8[>..]&, dst: u8, base: u8, disp: i64) {
    if disp == 0 {
        if dst != base { emit_mov_r64_r64(out, dst, base); }
        return;
    }
    let small = disp >= -128 && disp <= 127;
    let m: u8 = if small { 1 } else { 2 };
    out.append([rex(true, dst >= 8, false, base >= 8), 0x8d]);
    if (base & 7) == 4 {
        out.append([modrm(m, dst, 4), 0x24]);
    } else {
        out.push(modrm(m, dst, base));
    }
    if small { out.push(disp as! u8); }
    else { push_u32(out, disp as! u32); }
}

fn emit_lea_index(out: u8[>..]&, dst: u8, base: u8, index: u8, scale: u64) {
    let sc = scale_code(scale);
    let needs_disp = (base & 7) == 5;
    out.append([rex(true, dst >= 8, index >= 8, base >= 8), 0x8d,
                modrm(if needs_disp { 1 } else { 0 }, dst, 4), sib(sc, index, base)]);
    if needs_disp { out.push(0); }
}

fn emit_jmp_rsp8(out: u8[>..]&, disp: u8) {
    out.append([0xff, modrm(1, 4, 4), 0x24, disp]);
}

fn emit_jmp_rsp32(out: u8[>..]&, disp: u32) {
    out.append([0xff, modrm(2, 4, 4), 0x24]);
    push_u32(out, disp);
}

fn emit_jmp_rel32(out: u8[>..]&) -> i64 {
    out.push(0xe9);
    let pos = out.len;
    push_u32(out, 0);
    return pos;
}

fn emit_jcc_rel32(out: u8[>..]&, cc: u8) -> i64 {
    out.append([0x0f, 0x80 | (cc & 15)]);
    let pos = out.len;
    push_u32(out, 0);
    return pos;
}

fn emit_exit_stub_jump(out: u8[>..]&, reason: u64, guest_ip: u64, target: u64 = 0, patch_off: u64 = 0) {
    emit_mov_rsp32_u64(out, OFF_EXIT_REASON, reason);
    emit_mov_rsp32_u64(out, OFF_EXIT_GUEST_IP, guest_ip);
    if target != 0 { emit_mov_rsp32_u64(out, OFF_EXIT_TARGET, target); }
    emit_mov_rsp32_u64(out, OFF_EXIT_PATCH, patch_off);
    emit_jmp_rsp8(out, OFF_EXIT_STUB);
}

// Compute effective address of `mem` into `dst` (dst != 4, 12).
// Handles RSP base, RIP-relative, FS-relative, general base/index/scale/disp.
fn emit_effective_address(out: u8[>..]&, dst: u8, mem: knix_x64_user::Operand, next_ip: u64, flags_live: bool = true) {
    var has_value = false;
    if mem.rip_relative {
        emit_movabs(out, dst, next_ip + (mem.displacement as! u64));
        has_value = true;
    } else if mem.reg == knix_x64_user::RSP {
        emit_mov_r64_rsp8(out, dst, OFF_GUEST_RSP);
        has_value = true;
    } else if mem.reg != knix_x64_user::NO_REGISTER {
        let base = mem.reg as u8;
        if mem.index != knix_x64_user::NO_REGISTER && mem.displacement == 0 && !mem.fs_relative {
            emit_lea_index(out, dst, base, mem.index as u8, mem.scale);
            return;
        }
        emit_lea_base_disp(out, dst, base, mem.displacement);
        has_value = true;
    }

    if !has_value {
        if mem.fs_relative {
            emit_mov_r64_rsp8(out, dst, OFF_FS_BASE);
            if mem.displacement != 0 { emit_lea_base_disp(out, dst, dst, mem.displacement); }
        } else {
            emit_movabs(out, dst, mem.displacement as! u64);
        }
        has_value = true;
    } else if mem.fs_relative {
        if flags_live { out.push(0x9c); }
        emit_alu_r64_rsp8(out, 0x03, dst, OFF_FS_BASE + (if flags_live { 8 } else { 0 }));
        if flags_live { out.push(0x9d); }
    }

    if !mem.rip_relative && mem.index != knix_x64_user::NO_REGISTER {
        emit_lea_index(out, dst, dst, mem.index as u8, mem.scale);
    }
    if mem.reg == knix_x64_user::RSP && mem.displacement != 0 {
        emit_lea_base_disp(out, dst, dst, mem.displacement);
    }
}

fn pick_scratch(avoid1: i64, avoid2: i64 = -1, avoid3: i64 = -1) -> u8 {
    let candidates: u8[4] = [11, 10, 9, 8];
    for c in candidates {
        let v = c as i64;
        if v != avoid1 && v != avoid2 && v != avoid3 { return c; }
    }
    return 11;
}

// Re-encode a ModRM memory instruction replacing its memory operand with [addr_reg] (addr_reg in {8,9,10,11}).
fn rewrite_mem_to_reg(orig: const u8[:], addr_reg: u8, out: u8[>..]&) -> bool {
    if orig.len < 2 || addr_reg < 8 || addr_reg > 11 { return false; }
    var pos: i64 = 0;
    while pos < orig.len && (orig[pos] == 0x66 || orig[pos] == 0x64 || orig[pos] == 0xf0 ||
                             orig[pos] == 0xf2 || orig[pos] == 0xf3) {
        if orig[pos] != 0x64 { out.push(orig[pos]); }
        pos += 1;
    }
    var rex_byte: u8 = 0x40;
    if pos < orig.len && orig[pos] >= 0x40 && orig[pos] <= 0x4f {
        rex_byte = orig[pos];
        pos += 1;
    }
    rex_byte = (rex_byte & ~3) | 1; // REX.X = 0, REX.B = 1 (addr_reg >= 8)
    out.push(rex_byte);
    if pos >= orig.len { return false; }
    let op = orig[pos];
    out.push(op);
    pos += 1;
    if op == 0x0f {
        if pos >= orig.len { return false; }
        out.push(orig[pos]);
        pos += 1;
    }
    if pos >= orig.len { return false; }
    let mrm = orig[pos];
    pos += 1;
    let m = mrm >> 6;
    let reg_field = (mrm >> 3) & 7;
    let rm = mrm & 7;
    if m == 3 { return false; }
    var disp_len: i64 = 0;
    if rm == 4 {
        if pos >= orig.len { return false; }
        let sb = orig[pos] & 7;
        pos += 1;
        if m == 0 && sb == 5 { disp_len = 4; }
    } else if m == 0 && rm == 5 {
        disp_len = 4;
    }
    if m == 1 { disp_len = 1; }
    if m == 2 { disp_len = 4; }
    if pos + disp_len > orig.len { return false; }
    pos += disp_len;
    out.push(modrm(0, reg_field, addr_reg & 7));
    while pos < orig.len {
        out.push(orig[pos]);
        pos += 1;
    }
    return true;
}

fn raw_opcode_info(raw: const u8[:]) -> bool, bool, bool {
    // Returns (reads_flags, clobbers_all_flags, may_hw_fault) for a safe non-intercepted instruction.
    var pos: i64 = 0;
    var repeat: u8 = 0;
    while pos < raw.len && (raw[pos] == 0x66 || raw[pos] == 0x64 || raw[pos] == 0xf0 ||
                            raw[pos] == 0xf2 || raw[pos] == 0xf3) {
        if raw[pos] == 0xf2 || raw[pos] == 0xf3 { repeat = raw[pos]; }
        pos += 1;
    }
    if pos < raw.len && raw[pos] >= 0x40 && raw[pos] <= 0x4f { pos += 1; }
    if pos >= raw.len { return true, false, false; }
    let op = raw[pos];
    pos += 1;
    if op == 0x0f {
        if pos >= raw.len { return true, false, false; }
        let second = raw[pos];
        if (second >= 0x40 && second <= 0x4f) || (second >= 0x90 && second <= 0x9f) {
            return true, false, false;
        }
        let scalar_fp = (repeat == 0xf2 || repeat == 0xf3) &&
                        (second == 0x2a || second == 0x2c || second == 0x2d || second == 0x51 ||
                         (second >= 0x58 && second <= 0x5a) || (second >= 0x5c && second <= 0x5f));
        let cmp_fp = repeat == 0 && (second == 0x2e || second == 0x2f);
        if scalar_fp || cmp_fp { return false, cmp_fp, true; }
        if second == 0xaf { return false, false, false; } // imul r, r
        return true, false, false;
    }
    if op < 0x3e && (op & 7) <= 5 {
        if op >= 0x10 && op < 0x20 { return true, false, false; } // adc / sbb
        return false, true, false;
    }
    if op == 0x80 || op == 0x81 || op == 0x83 {
        if pos >= raw.len { return true, false, false; }
        let group = (raw[pos] >> 3) & 7;
        if group == 2 || group == 3 { return true, false, false; }
        return false, true, false;
    }
    if op == 0x84 || op == 0x85 || op == 0xa8 || op == 0xa9 { return false, true, false; }
    if op == 0xf6 || op == 0xf7 {
        if pos >= raw.len { return true, false, false; }
        let group = (raw[pos] >> 3) & 7;
        if group == 0 { return false, true, false; } // test
        if group >= 6 { return false, false, true; } // div / idiv (#DE)
        return false, false, false;
    }
    if (op >= 0x88 && op <= 0x8b) || (op >= 0xb0 && op <= 0xbf) || op == 0x90 || op == 0x63 ||
       op == 0x8d || op == 0xc6 || op == 0xc7 || op == 0x98 || op == 0x99 {
        return false, false, false;
    }
    return true, false, false;
}

fn is_tier1_memory_op(op: knix_x64_user::Op) -> bool {
    return op == .Move || op == .Extend || op == .Add || op == .Subtract ||
           op == .And || op == .Or || op == .Xor || op == .Compare || op == .Test ||
           op == .Increment || op == .Decrement || op == .ConditionalMove ||
           op == .SetCondition || op == .Shift || op == .CompareExchange ||
           op == .Exchange || op == .ExchangeAdd || op == .ScalarFromInteger || op == .ScalarToInteger ||
           vector_memory_op(op);
}

fn vector_memory_op(op: knix_x64_user::Op) -> bool {
    return op == .VectorMove || op == .VectorScalar || op == .ScalarFloatMove || op == .VectorInsertWord ||
           op == .ScalarFloatMath || op == .ScalarFloatCompare || op == .VectorUnpack || op == .VectorFloatMath ||
           op == .VectorAnd || op == .VectorAndNot || op == .VectorOr || op == .VectorXor ||
           op == .VectorAddQwords || op == .VectorSubtractQwords ||
           op == .VectorCompareBytes || op == .VectorCompareWords || op == .VectorCompareDwords ||
           op == .VectorAddWords || op == .VectorAddDwords || op == .VectorMaxBytes || op == .VectorMinBytes;
}

fn insn_reads_flags(insn: knix_x64_user::Instruction, raw: const u8[:]) -> bool {
    if insn.flow != .Next { return insn.flow != .Jump; }
    if !insn.intercept {
        let r, _, _ = raw_opcode_info(raw);
        return r;
    }
    let op = insn.op;
    return op == .ConditionalMove || op == .SetCondition || op == .AddCarry ||
           op == .SubtractBorrow || op == .Increment || op == .Decrement || op == .Shift ||
           op == .LoadString || op == .MoveString || op == .StoreString;
}

fn insn_clobbers_all_flags(insn: knix_x64_user::Instruction, raw: const u8[:]) -> bool {
    if insn.flow != .Next { return false; }
    if !insn.intercept {
        let _, c, _ = raw_opcode_info(raw);
        return c;
    }
    let op = insn.op;
    return op == .Add || op == .Subtract || op == .And || op == .Or ||
           op == .Xor || op == .Compare || op == .Test;
}

// Inline stack-window check on `addr_reg` (which holds exact 64-bit EA).
// On success: `addr_reg` still holds EA (if `keep_ea`), `flags` restored (if `flags_live`).
// On miss: jumps to cold stub that checks ARENA / IMG0 / IMG1 or exits OOB_FAULT.
fn emit_inline_window_check(out: u8[>..]&, cold: ColdWindowCheck[>..]&, addr_reg: u8, width: u64,
                            guest_ip: u64, flags_live: bool, keep_ea: bool) {
    let bias: u8 = if flags_live { 8 } else { 0 };
    if flags_live { out.push(0x9c); } // pushfq (shifts RSP by -8)
    emit_alu_r64_rsp8(out, 0x2b, addr_reg, OFF_STACK_BASE + bias);
    var jc_pos: i64 = -1;
    if width > 1 {
        emit_add_r64_imm8(out, addr_reg, (width - 1) as u8);
        jc_pos = emit_jcc_rel32(out, 2); // jc cold
    }
    emit_alu_r64_rsp8(out, 0x3b, addr_reg, OFF_STACK_LEN + bias);
    let jae_pos = emit_jcc_rel32(out, 3); // jae cold
    if keep_ea {
        if width > 1 { emit_sub_r64_imm8(out, addr_reg, (width - 1) as u8); }
        emit_alu_r64_rsp8(out, 0x03, addr_reg, OFF_STACK_BASE + bias);
    }
    let resume_pos = out.len;
    if flags_live { out.push(0x9d); } // popfq
    cold.push(ColdWindowCheck { jae_pos, resume_pos, addr_reg, width, guest_ip, flags_live, keep_ea });
    if jc_pos >= 0 {
        cold.push(ColdWindowCheck { jc_pos, resume_pos, addr_reg, width, guest_ip, flags_live, keep_ea });
    }
}

fn emit_cold_window_checks(out: u8[>..]&, cold: const ColdWindowCheck[:], relocate_main: bool) {
    var i: i64 = 0;
    while i < cold.len {
        let entry = cold[i];
        let has_pair = i + 1 < cold.len && cold[i + 1].resume_pos == entry.resume_pos &&
                       cold[i + 1].guest_ip == entry.guest_ip && cold[i + 1].addr_reg == entry.addr_reg;
        let stub_start = out.len;
        patch_rel(out, entry.jump_pos, stub_start);
        if has_pair {
            let pair = cold[i + 1];
            patch_rel(out, pair.jump_pos, stub_start);
        }
        let r = entry.addr_reg;
        let w = entry.width;
        let bias: u8 = if entry.flags_live { 8 } else { 0 };
        // Reconstruct original EA from stack check.
        if w > 1 { emit_sub_r64_imm8(out, r, (w - 1) as u8); }
        emit_alu_r64_rsp8(out, 0x03, r, OFF_STACK_BASE + bias);

        let bases: u8[3] = [OFF_ARENA_START, OFF_IMG0_START, OFF_IMG1_START];
        let lens: u8[3] = [OFF_ARENA_LEN, OFF_IMG0_LEN, OFF_IMG1_LEN];
        for idx in 3 {
            emit_alu_r64_rsp8(out, 0x2b, r, bases[idx] + bias);
            var jc_next: i64 = -1;
            if w > 1 {
                emit_add_r64_imm8(out, r, (w - 1) as u8);
                jc_next = emit_jcc_rel32(out, 2); // jc next_window
            }
            emit_alu_r64_rsp8(out, 0x3b, r, lens[idx] + bias);
            let jae_next = emit_jcc_rel32(out, 3); // jae next_window
            if entry.keep_ea {
                if w > 1 { emit_sub_r64_imm8(out, r, (w - 1) as u8); }
                emit_alu_r64_rsp8(out, 0x03, r, bases[idx] + bias);
                // Bounds are checked in guest coordinates. Only the final
                // memory operand uses the backing address, never LEA or RIP.
                if relocate_main && idx == 1 {
                    out.append([rex(true, r >= 8, false, false), 0x03, modrm(2, r, 4), 0x24]);
                    push_u32(out, OFF_IMG0_BIAS + bias);
                }
            }
            let jmp_resume = emit_jmp_rel32(out);
            patch_rel(out, jmp_resume, entry.resume_pos);
            let next_start = out.len;
            patch_rel(out, jae_next, next_start);
            if jc_next >= 0 {
                patch_rel(out, jc_next, next_start);
            }
            if idx < 2 {
                if w > 1 { emit_sub_r64_imm8(out, r, (w - 1) as u8); }
                emit_alu_r64_rsp8(out, 0x03, r, bases[idx] + bias);
            }
        }
        // Out of all guest windows -> restore flags & scratch, exit OOB_FAULT.
        if entry.flags_live { out.push(0x9d); } // popfq
        emit_mov_r64_rsp8(out, r, OFF_SAVE_SCRATCH);
        emit_exit_stub_jump(out, EXIT_OOB_FAULT, entry.guest_ip);
        i += if has_pair { 2 } else { 1 };
    }
}

// Emit indirect lookup into code_table for target held in `r11` (original r11 saved in OFF_SAVE_SCRATCH).
fn emit_indirect_dispatch(out: u8[>..]&, guest_ip: u64) {
    emit_mov_rsp32_r64(out, OFF_SAVE_SCRATCH2, 10); // save r10 before pushfq
    out.push(0x9c); // pushfq (shifts RSP by -8)
    emit_mov_r64_r64(out, 10, 11); // r10 = target
    out.append([0x49, 0xc1, 0xea, 0x04]); // shr r10, 4
    out.append([0x4d, 0x31, 0xda]); // xor r10, r11
    out.append([0x49, 0x81, 0xe2]); // and r10, CODE_TABLE_MASK
    push_u32(out, CODE_TABLE_MASK);
    out.append([0x49, 0xc1, 0xe2, 0x04]); // shl r10, 4 (*16 bytes/entry)
    out.append([0x4c, 0x03, modrm(2, 2, 4), 0x24]); // add r10, [rsp + OFF_CODE_TABLE + 8]
    push_u32(out, OFF_CODE_TABLE + 8);
    out.append([0x4d, 0x39, 0x1a]); // cmp [r10], r11
    let jne_miss = emit_jcc_rel32(out, 5); // jne miss
    // Hit: load host_ip = [r10 + 8], store to [rsp + OFF_HOST_TARGET + 8], popfq, restore r10 & r11, jmp!
    out.append([0x4d, 0x8b, 0x52, 0x08]); // mov r10, [r10 + 8]
    emit_mov_rsp32_r64(out, OFF_HOST_TARGET + 8, 10);
    out.push(0x9d); // popfq
    emit_mov_r64_rsp32(out, 10, OFF_SAVE_SCRATCH2);
    emit_mov_r64_rsp8(out, 11, OFF_SAVE_SCRATCH);
    emit_jmp_rsp32(out, OFF_HOST_TARGET);

    let miss_pos = out.len;
    patch_rel(out, jne_miss, miss_pos);
    emit_mov_rsp32_r64(out, OFF_EXIT_TARGET + 8, 11);
    out.push(0x9d); // popfq
    emit_mov_r64_rsp32(out, 10, OFF_SAVE_SCRATCH2);
    emit_mov_r64_rsp8(out, 11, OFF_SAVE_SCRATCH);
    emit_mov_rsp32_u64(out, OFF_EXIT_REASON, EXIT_INDIRECT);
    emit_mov_rsp32_u64(out, OFF_EXIT_GUEST_IP, guest_ip);
    emit_mov_rsp32_u64(out, OFF_EXIT_PATCH, 0);
    emit_jmp_rsp8(out, OFF_EXIT_STUB);
}

fn find_local_entry(result: const BlockResult&, target_ip: u64) -> i64 {
    for ip, idx in result.entries_guest {
        if ip == target_ip { return idx; }
    }
    return -1;
}

fn emit_counted_yield_check(out: u8[>..]&, target_ip: u64, flags_live: bool, yields: i64[>..]&, yield_targets: u64[>..]&, yield_flags: bool[>..]&) {
    let bias: u8 = if flags_live { 8 } else { 0 };
    if flags_live { out.push(0x9c); } // pushfq (shifts RSP by -8)
    out.append([0x48, 0xff, modrm(1, 1, 4), 0x24, OFF_SLICE_BUDGET + bias]);
    let jle_pos = emit_jcc_rel32(out, 14); // jle yield_stub
    if flags_live { out.push(0x9d); } // popfq
    yields.push(jle_pos);
    yield_targets.push(target_ip);
    yield_flags.push(flags_live);
}

fn emit_tier1_instruction(out: u8[>..]&, traps: TrapSite[>..]&, cold: ColdWindowCheck[>..]&,
                          insn: knix_x64_user::Instruction, raw: const u8[:], ip: u64,
                          flags_live: bool, relocate_main: bool) -> bool {
    let next_ip = ip + (insn.length as u64);
    if insn.op == .Prefetch { out.push(0x90); return true; }
    let op = insn.op;

    // 1. LEA (Op.Address) — touches RSP or RIP; no memory access!
    if op == .Address {
        if insn.dst.location != .Register || insn.dst.width < 4 { return false; }
        let dst = insn.dst.reg;
        let is_rsp_dst = dst == knix_x64_user::RSP;
        let target_reg = if is_rsp_dst || dst == insn.src.index { pick_scratch(dst, insn.src.reg, insn.src.index) } else { dst as u8 };
        let use_scratch = is_rsp_dst || dst == insn.src.index;
        if use_scratch { emit_mov_rsp8_r64(out, OFF_SAVE_SCRATCH, target_reg); }
        emit_effective_address(out, target_reg, insn.src, next_ip, flags_live);
        if insn.dst.width == 4 { emit_mov_r32_r32(out, target_reg, target_reg); }
        if is_rsp_dst {
            emit_mov_rsp8_r64(out, OFF_GUEST_RSP, target_reg);
            emit_mov_r64_rsp8(out, target_reg, OFF_SAVE_SCRATCH);
        } else if use_scratch {
            emit_mov_r64_r64(out, dst as u8, target_reg);
            emit_mov_r64_rsp8(out, target_reg, OFF_SAVE_SCRATCH);
        }
        return true;
    }

    // 2. PUSH reg / imm
    if op == .Push && (insn.src.location == .Register || insn.src.location == .Immediate) {
        let src_reg = if insn.src.location == .Register { insn.src.reg } else { -1 };
        let tmp = pick_scratch(src_reg);
        emit_mov_rsp8_r64(out, OFF_SAVE_SCRATCH, tmp);
        emit_mov_r64_rsp8(out, tmp, OFF_GUEST_RSP);
        emit_lea_base_disp(out, tmp, tmp, -8);
        emit_inline_window_check(out, cold, tmp, 8, ip, flags_live, true);
        if insn.src.location == .Register {
            if src_reg == knix_x64_user::RSP {
                let tmp2 = pick_scratch(tmp);
                emit_mov_rsp32_r64(out, OFF_SAVE_SCRATCH2, tmp2);
                emit_mov_r64_rsp8(out, tmp2, OFF_GUEST_RSP);
                traps.push(TrapSite { out.len as u32, ip, tmp, tmp2 });
                out.append([rex(true, tmp2 >= 8, false, tmp >= 8), 0x89, modrm(0, tmp2, tmp)]);
                emit_mov_r64_rsp32(out, tmp2, OFF_SAVE_SCRATCH2);
            } else {
                let sr = src_reg as u8;
                traps.push(TrapSite { out.len as u32, ip, tmp });
                out.append([rex(true, sr >= 8, false, tmp >= 8), 0x89, modrm(0, sr, tmp)]);
            }
        } else {
            traps.push(TrapSite { out.len as u32, ip, tmp });
            out.append([rex(true, false, false, tmp >= 8), 0xc7, modrm(0, 0, tmp)]);
            push_u32(out, (insn.src.value & 0xffffffff) as u32);
        }
        emit_mov_rsp8_r64(out, OFF_GUEST_RSP, tmp);
        emit_mov_r64_rsp8(out, tmp, OFF_SAVE_SCRATCH);
        return true;
    }

    // 3. POP reg (dst != RSP)
    if op == .Pop && insn.dst.location == .Register && insn.dst.reg != knix_x64_user::RSP {
        let dst = insn.dst.reg as u8;
        let tmp = pick_scratch(insn.dst.reg);
        emit_mov_rsp8_r64(out, OFF_SAVE_SCRATCH, tmp);
        emit_mov_r64_rsp8(out, tmp, OFF_GUEST_RSP);
        emit_inline_window_check(out, cold, tmp, 8, ip, flags_live, true);
        traps.push(TrapSite { out.len as u32, ip, tmp });
        out.append([rex(true, dst >= 8, false, tmp >= 8), 0x8b, modrm(0, dst, tmp)]);
        emit_lea_base_disp(out, tmp, tmp, 8);
        emit_mov_rsp8_r64(out, OFF_GUEST_RSP, tmp);
        emit_mov_r64_rsp8(out, tmp, OFF_SAVE_SCRATCH);
        return true;
    }

    // 4. LEAVE (guest_rsp = rbp; pop rbp)
    if op == .Leave {
        let tmp: u8 = 11;
        emit_mov_rsp8_r64(out, OFF_SAVE_SCRATCH, tmp);
        emit_mov_r64_r64(out, tmp, 5); // r11 = rbp
        emit_inline_window_check(out, cold, tmp, 8, ip, flags_live, true);
        traps.push(TrapSite { out.len as u32, ip, tmp });
        out.append([rex(true, false, false, true), 0x8b, modrm(0, 5, tmp)]); // mov rbp, [r11]
        emit_lea_base_disp(out, tmp, tmp, 8);
        emit_mov_rsp8_r64(out, OFF_GUEST_RSP, tmp);
        emit_mov_r64_rsp8(out, tmp, OFF_SAVE_SCRATCH);
        return true;
    }

    // 5. Register-only operations touching RSP (mov rbp, rsp; mov rsp, rbp; sub/add rsp, imm)
    if insn.dst.location != .Memory && insn.src.location != .Memory {
        if op == .Move && insn.dst.location == .Register && insn.src.location == .Register &&
           insn.dst.width == 8 && insn.src.width == 8 {
            if insn.src.reg == knix_x64_user::RSP && insn.dst.reg != knix_x64_user::RSP {
                emit_mov_r64_rsp8(out, insn.dst.reg as u8, OFF_GUEST_RSP);
                return true;
            }
            if insn.dst.reg == knix_x64_user::RSP && insn.src.reg != knix_x64_user::RSP {
                emit_mov_rsp8_r64(out, OFF_GUEST_RSP, insn.src.reg as u8);
                return true;
            }
        }
        // RSP is the trusted frame pointer in translated code. Operate on
        // the saved guest stack pointer for variable-size stack adjustments.
        if (op == .Subtract || op == .Add || op == .And || op == .Compare || op == .Test) &&
           insn.dst.location == .Register && insn.dst.reg == knix_x64_user::RSP && insn.dst.width == 8 &&
           insn.src.location == .Register && insn.src.reg != knix_x64_user::RSP && insn.src.width == 8 {
            let src = insn.src.reg as u8;
            let opcode: u8 = if op == .Subtract { 0x29 } else if op == .And { 0x21 }
                             else if op == .Compare { 0x39 } else if op == .Test { 0x85 } else { 0x01 };
            out.append([rex(true, src >= 8, false, false), opcode, modrm(1, src & 7, 4), 0x24, OFF_GUEST_RSP]);
            return true;
        }
        if (op == .Add || op == .Subtract || op == .Test || op == .Compare || op == .And) &&
           insn.dst.location == .Register && insn.dst.reg == knix_x64_user::RSP &&
           insn.dst.width == 8 && insn.src.location == .Immediate {
            let imm = insn.src.value as! i64;
            if imm >= -2147483648 && imm <= 2147483647 {
                let group: u8 = if op == .Subtract { 5 } else if op == .Compare { 7 } else if op == .And { 4 } else { 0 };
                let opcode: u8 = if op == .Test { 0xf7 } else { 0x81 };
                out.append([0x48, opcode, modrm(1, group, 4), 0x24, OFF_GUEST_RSP]);
                push_u32(out, (insn.src.value & 0xffffffff) as u32);
                return true;
            }
        }
        return false;
    }

    // 6. Tier-1 Memory operations (mov/movzx/movsx/alu/cmp/test/inc/dec/cmov/setcc/vector_move)
    if !is_tier1_memory_op(op) { return false; }
    if insn.dst.location == .HighByte || insn.src.location == .HighByte { return false; }
    let dst_mem = insn.dst.location == .Memory;
    let mem = if dst_mem { insn.dst } else { insn.src };
    let other = if dst_mem { insn.src } else { insn.dst };
    if other.location == .Memory && op != .Increment && op != .Decrement { return false; }
    // cvtsi2ss/cvtsi2sd with a memory source writes an XMM register.
    // XMM4 is not the stack pointer. Keep register-only conversions that
    // touch guest RSP on the emulated path.
    let vector_register = vector_memory_op(op) || (op == .ScalarFromInteger && mem.location == .Memory);
    if (op == .ScalarFromInteger || op == .ScalarToInteger) && mem.location != .Memory { return false; }
    if other.location == .Register && !vector_register && other.reg == knix_x64_user::RSP { return false; }

    let needs_rewrite = relocate_main || mem.reg == knix_x64_user::RSP || mem.rip_relative || mem.fs_relative;
    if !needs_rewrite {
        // Verbatim fast path: compute EA into scratch, check guest windows, restore scratch, emit original bytes!
        let tmp = pick_scratch(mem.reg, mem.index);
        emit_mov_rsp8_r64(out, OFF_SAVE_SCRATCH, tmp);
        emit_effective_address(out, tmp, mem, next_ip, flags_live);
        emit_inline_window_check(out, cold, tmp, mem.width, ip, flags_live, false);
        emit_mov_r64_rsp8(out, tmp, OFF_SAVE_SCRATCH);
        traps.push(TrapSite { out.len as u32, ip, NO_SPILL });
        out.append(raw);
        return true;
    }

    // Rewritten fast path for [rsp + ...], [rip + ...], fs:[...]!
    let other_reg = if other.location == .Register && !vector_register { other.reg } else { -1 };
    let tmp = pick_scratch(other_reg, mem.reg, mem.index);
    emit_mov_rsp8_r64(out, OFF_SAVE_SCRATCH, tmp);
    emit_effective_address(out, tmp, mem, next_ip, flags_live);
    emit_inline_window_check(out, cold, tmp, mem.width, ip, flags_live, true);
    let trap_pos = out.len;
    if !rewrite_mem_to_reg(raw, tmp, out) {
        return false;
    }
    traps.push(TrapSite { trap_pos as u32, ip, tmp });
    emit_mov_r64_rsp8(out, tmp, OFF_SAVE_SCRATCH);
    return true;
}

fn translate_block(code_map: const knix_x64_code::CodeMap&, start_ip: u64, time_slicing: bool,
                   result: BlockResult&, base_offset: u64 = 0, relocate_main: bool = false) {
    reset_result(result);
    let region = knix_x64_code::region_at(code_map, start_ip);
    if region.size == 0 { return; }
    let region_end = region.offset + region.size;

    // Pass 1: decode up to MAX_BLOCK_INSNS sequential instructions in this region.
    var insns: knix_x64_user::Instruction[..MAX_BLOCK_INSNS] = [];
    var ips: u64[..MAX_BLOCK_INSNS] = [];
    var offsets: i64[..MAX_BLOCK_INSNS] = [];
    var cursor_ip = start_ip;
    var cursor_off = region.offset + ((start_ip - region.address) as i64);

    for _ in MAX_BLOCK_INSNS {
        if cursor_off >= region_end { break; }
        let mark = knix_x64_code::mark_offset(code_map, cursor_off);
        if mark != knix_x64_user::INSTRUCTION && mark != knix_x64_user::TRAP { break; }
        let insn = knix_x64_user::decode(code_map.original[cursor_off..region_end]);
        if insn.length == 0 || cursor_off + insn.length > region_end { break; }
        insns.push(insn);
        ips.push(cursor_ip);
        offsets.push(cursor_off);
        cursor_ip += insn.length as u64;
        cursor_off += insn.length;
        if insn.flow == .Jump || insn.flow == .Call || insn.flow == .Return ||
           insn.flow == .IndirectJump || insn.flow == .IndirectCall ||
           insn.flow == .Syscall || insn.flow == .Fault {
            break;
        }
    }
    if insns.len == 0 { return; }

    // Pass 2: backward RFLAGS liveness analysis.
    var flags_live: bool[MAX_BLOCK_INSNS] = [true; MAX_BLOCK_INSNS];
    var live = true;
    var idx = insns.len - 1;
    while idx >= 0 {
        let raw = code_map.original[offsets[idx]..offsets[idx] + insns[idx].length];
        if insn_reads_flags(insns[idx], raw) {
            live = true;
        } else if insn_clobbers_all_flags(insns[idx], raw) {
            live = false;
        }
        flags_live[idx] = live;
        idx -= 1;
    }

    // Pass 3: emit native SFI code.
    var cold: ColdWindowCheck[>..] = [];
    var branches: PendingBranch[>..] = [];
    var yields: i64[>..] = [];
    var yield_targets: u64[>..] = [];
    var yield_flags: bool[>..] = [];
    var fell_through = true;

    for i in insns.len {
        let insn = insns[i];
        let ip = ips[i];
        let next_ip = ip + (insn.length as u64);
        let raw = code_map.original[offsets[i]..offsets[i] + insn.length];
        result.entries_guest.push(ip);
        result.entries_host.push(result.code.len as u32);

        if insn.flow == .Syscall {
            emit_exit_stub_jump(result.code, EXIT_SYSCALL, ip);
            fell_through = false;
            break;
        }
        if insn.flow == .Fault {
            emit_exit_stub_jump(result.code, EXIT_FALLBACK, ip);
            fell_through = false;
            break;
        }
        if insn.flow == .Jump {
            let target = next_ip + (insn.displacement as! u64);
            let backward = insn.displacement <= -insn.length;
            if time_slicing && backward {
                emit_counted_yield_check(result.code, target, flags_live[i], yields, yield_targets, yield_flags);
            }
            let jmp_pos = emit_jmp_rel32(result.code);
            branches.push(PendingBranch { jmp_pos, target, ip, backward, false, 0, flags_live[i] });
            fell_through = false;
            break;
        }
        if insn.flow == .Branch {
            let target = next_ip + (insn.displacement as! u64);
            let backward = insn.displacement <= -insn.length;
            let local = find_local_entry(result, target);
            if local >= 0 && !(time_slicing && backward) {
                let jcc_pos = emit_jcc_rel32(result.code, insn.condition);
                let target_host = result.entries_host[local] as i64;
                patch_rel(result.code, jcc_pos, target_host);
            } else {
                let jcc_pos = emit_jcc_rel32(result.code, insn.condition);
                branches.push(PendingBranch { jcc_pos, target, ip, backward, true, insn.condition, flags_live[i] });
            }
            continue;
        }
        if insn.flow == .Call {
            let target = next_ip + (insn.displacement as! u64);
            if !knix_x64_code::permits_entry(code_map, target) {
                emit_exit_stub_jump(result.code, EXIT_FALLBACK, ip);
                fell_through = false;
                break;
            }
            let tmp: u8 = 11;
            emit_mov_rsp8_r64(result.code, OFF_SAVE_SCRATCH, tmp);
            emit_mov_r64_rsp8(result.code, tmp, OFF_GUEST_RSP);
            emit_lea_base_disp(result.code, tmp, tmp, -8);
            emit_inline_window_check(result.code, cold, tmp, 8, ip, flags_live[i], true);
            if next_ip <= 0x7fffffff {
                result.traps.push(TrapSite { result.code.len as u32, ip, tmp });
                result.code.append([rex(true, false, false, true), 0xc7, modrm(0, 0, tmp)]);
                push_u32(result.code, next_ip as u32);
            } else {
                emit_mov_rsp32_r64(result.code, OFF_SAVE_SCRATCH2, 10);
                emit_movabs(result.code, 10, next_ip);
                result.traps.push(TrapSite { result.code.len as u32, ip, tmp, 10 });
                result.code.append([rex(true, true, false, true), 0x89, modrm(0, 10, tmp)]);
                emit_mov_r64_rsp32(result.code, 10, OFF_SAVE_SCRATCH2);
            }
            emit_mov_rsp8_r64(result.code, OFF_GUEST_RSP, tmp);
            emit_mov_r64_rsp8(result.code, tmp, OFF_SAVE_SCRATCH);
            let jmp_pos = emit_jmp_rel32(result.code);
            branches.push(PendingBranch { jmp_pos, target, ip, false, false, 0, false });
            fell_through = false;
            break;
        }
        if insn.flow == .Return {
            emit_mov_rsp8_r64(result.code, OFF_SAVE_SCRATCH, 11);
            emit_mov_r64_rsp8(result.code, 11, OFF_GUEST_RSP);
            emit_inline_window_check(result.code, cold, 11, 8, ip, true, true);
            // Keep guest_rsp unchanged until load succeeds (for exact #PF!).
            emit_mov_rsp32_r64(result.code, OFF_SAVE_SCRATCH2, 10);
            result.traps.push(TrapSite { result.code.len as u32, ip, 11, 10 });
            result.code.append([rex(true, true, false, true), 0x8b, modrm(0, 10, 11)]); // mov r10, [r11]
            emit_lea_base_disp(result.code, 11, 11, 8 + (insn.immediate as i64));
            emit_mov_rsp8_r64(result.code, OFF_GUEST_RSP, 11);
            emit_mov_r64_r64(result.code, 11, 10);
            emit_mov_r64_rsp32(result.code, 10, OFF_SAVE_SCRATCH2);
            emit_indirect_dispatch(result.code, ip);
            fell_through = false;
            break;
        }
        if insn.flow == .IndirectJump && insn.src.location == .Register && insn.src.reg != knix_x64_user::RSP {
            emit_mov_rsp8_r64(result.code, OFF_SAVE_SCRATCH, 11);
            if insn.src.reg != 11 { emit_mov_r64_r64(result.code, 11, insn.src.reg as u8); }
            emit_indirect_dispatch(result.code, ip);
            fell_through = false;
            break;
        }
        if insn.flow == .IndirectJump || insn.flow == .IndirectCall {
            emit_exit_stub_jump(result.code, EXIT_FALLBACK, ip);
            fell_through = false;
            break;
        }

        // Non-control-flow instruction
        if !insn.intercept {
            let _, _, hw_fault = raw_opcode_info(raw);
            if hw_fault { result.traps.push(TrapSite { result.code.len as u32, ip, NO_SPILL }); }
            result.code.append(raw);
        } else {
            let saved_len = result.code.len;
            let saved_traps = result.traps.len;
            let saved_cold = cold.len;
            if !emit_tier1_instruction(result.code, result.traps, cold, insn, raw, ip, flags_live[i], relocate_main) {
                result.code.resize(saved_len, 0);
                result.traps.resize(saved_traps, TrapSite {});
                cold.resize(saved_cold, ColdWindowCheck {});
                emit_exit_stub_jump(result.code, EXIT_FALLBACK, ip);
                fell_through = false;
                break;
            }
        }
    }

    if fell_through {
        let jmp_pos = emit_jmp_rel32(result.code);
        branches.push(PendingBranch { jmp_pos, cursor_ip, ips[ips.len - 1], false, false, 0, true });
    }

    // Pass 4: emit cold window checks, yield stubs, and inter-block branch miss stubs.
    emit_cold_window_checks(result.code, cold[..], relocate_main);

    for y_idx in yields.len {
        let stub = result.code.len;
        patch_rel(result.code, yields[y_idx], stub);
        if yield_flags[y_idx] { result.code.push(0x9d); } // popfq
        emit_exit_stub_jump(result.code, EXIT_YIELD, yield_targets[y_idx]);
    }

    for br in branches {
        let local = find_local_entry(result, br.target_ip);
        if local >= 0 && !(time_slicing && br.backward && br.is_jcc) {
            let target_host = result.entries_host[local] as i64;
            patch_rel(result.code, br.jump_pos, target_host);
            continue;
        }
        let stub = result.code.len;
        patch_rel(result.code, br.jump_pos, stub);
        if br.is_jcc && time_slicing && br.backward {
            // Counted yield check on taken backward conditional branch.
            let target_flags_live = if local >= 0 { flags_live[local] } else { true };
            let bias: u8 = if target_flags_live { 8 } else { 0 };
            if target_flags_live { result.code.push(0x9c); } // pushfq
            result.code.append([0x48, 0xff, modrm(1, 1, 4), 0x24, OFF_SLICE_BUDGET + bias]);
            let jle_yield = emit_jcc_rel32(result.code, 14);
            if target_flags_live { result.code.push(0x9d); } // popfq
            if local >= 0 {
                let jmp_back = emit_jmp_rel32(result.code);
                let target_host = result.entries_host[local] as i64;
                patch_rel(result.code, jmp_back, target_host);
            } else {
                let patch_pos = emit_jmp_rel32(result.code);
                let miss = result.code.len;
                patch_rel(result.code, patch_pos, miss);
                result.patch_offsets.push(patch_pos as u32);
                result.patch_targets.push(br.target_ip);
                emit_exit_stub_jump(result.code, EXIT_BLOCK_MISS, br.guest_ip, br.target_ip,
                                    base_offset + (patch_pos as u64) + 1);
            }
            let yield_stub = result.code.len;
            patch_rel(result.code, jle_yield, yield_stub);
            if target_flags_live { result.code.push(0x9d); } // popfq
            emit_exit_stub_jump(result.code, EXIT_YIELD, br.target_ip);
        } else {
            // Patchable miss stub: br.jump_pos itself gets patched when target block is compiled!
            result.patch_offsets.push(br.jump_pos as u32);
            result.patch_targets.push(br.target_ip);
            emit_exit_stub_jump(result.code, EXIT_BLOCK_MISS, br.guest_ip, br.target_ip,
                                base_offset + (br.jump_pos as u64) + 1);
        }
    }

    result.ok = true;
}
