namespace knix_arm64_user;

// Fixed-width 32-bit AArch64 instruction encodings & SFI classification
// for zero-HV user-mode Linux AArch64 execution (macOS Apple Silicon).
let INSN_SVC_LINUX: u32 = 0xd4000001;       // svc #0 (Linux AArch64 syscall)
let INSN_BRK_SYSCALL: u32 = 0xd4296000;     // brk #0x4b00 (reserved knix syscall trap)
let INSN_RET: u32 = 0xd65f03c0;             // ret (x30)

enum InsnClass {
    Safe,
    LinuxSvc,
    ReadTpidrEl0,
    WriteTpidrEl0,
    Forbidden,
}

// Exhaustive, fail-closed AArch64 32-bit instruction classifier.
// Guarantees NO raw SVC (other than Linux SVC #0 which is intercepted), HVC, SMC,
// HLT, DCPS, ERET, DRPS, privileged MRS/MSR, or unauthorized SYS/TLBI/AT/DC/IC
// instruction is ever classified as Safe.
fn classify_insn(insn: u32) -> InsnClass {
    let top8 = (insn >> 24) & 0xff;

    // Group 0xd4xxxxxx: Exception generation (SVC / HVC / SMC / BRK / HLT / DCPS)
    if top8 == 0xd4 {
        if insn == INSN_SVC_LINUX { return .LinuxSvc; }
        // Reserve BRK #0x4b00..0x4b7f (0xd4296000..0xd4296fe0) exclusively for our rewritten
        // syscall & TPIDR_EL0 traps; allow other BRK (compiler traps like brk #1).
        if (insn & 0xffe0001f) == 0xd4200000 {
            if (insn & 0xfffff000) == 0xd4296000 { return .Forbidden; }
            return .Safe;
        }
        // Reject all other SVC #imm (including macOS SVC #0x80), HVC, SMC, HLT, DCPS1..3, etc.
        return .Forbidden;
    }

    // Group 0xd5xxxxxx: System instructions — DENY-BY-DEFAULT with strict EL0 allowlist.
    if top8 == 0xd5 {
        // Guest TLS register (TPIDR_EL0) — explicitly tracked.
        let reg_masked = insn & 0xffffffe0;
        if reg_masked == 0xd53bd040 { return .ReadTpidrEl0; }   // mrs Xt, tpidr_el0
        if reg_masked == 0xd51bd040 { return .WriteTpidrEl0; }  // msr tpidr_el0, Xt

        // Architectural HINTs (NOP, YIELD, WFE, SEV, BTI, PACIASP, AUTIASP, XPACLRI, etc.)
        if (insn & 0xfffff01f) == 0xd503201f { return .Safe; }
        // Memory & instruction barriers: CLREX (op2=2), DSB (4), DMB (5), ISB (6), SB (7)
        if (insn & 0xfffff01f) == 0xd503301f {
            let op2 = (insn >> 5) & 7;
            if op2 >= 2 && op2 <= 7 && op2 != 3 { return .Safe; }
            return .Forbidden;
        }

        // Safe EL0 user-accessible system registers (FP/SIMD flags, NZCV, cache geometry, counters, RNDR)
        if reg_masked == 0xd53b4400 || reg_masked == 0xd51b4400 || // MRS/MSR FPCR
           reg_masked == 0xd53b4420 || reg_masked == 0xd51b4420 || // MRS/MSR FPSR
           reg_masked == 0xd53b4200 || reg_masked == 0xd51b4200 || // MRS/MSR NZCV
           reg_masked == 0xd53b0020 ||                             // MRS CTR_EL0
           reg_masked == 0xd53b00e0 ||                             // MRS DCZID_EL0
           reg_masked == 0xd53be000 ||                             // MRS CNTFRQ_EL0
           reg_masked == 0xd53be040 ||                             // MRS CNTVCT_EL0
           reg_masked == 0xd53b2400 ||                             // MRS RNDR
           reg_masked == 0xd53b2420 {                              // MRS RNDRRS
            return .Safe;
        }

        // Safe EL0 cache maintenance used by glibc/musl memcpy/memset & JITs
        if reg_masked == 0xd50b7420 || // DC ZVA, Xt
           reg_masked == 0xd50b7a20 || // DC CVAC, Xt
           reg_masked == 0xd50b7b20 || // DC CVAU, Xt
           reg_masked == 0xd50b7e20 || // DC CIVAC, Xt
           reg_masked == 0xd50b7520 {  // IC IVAU, Xt
            return .Safe;
        }

        // Everything else in 0xd5xxxxxx (privileged MSR/MRS, DAIF, SYS/SYSL, AT, TLBI, etc.) is forbidden.
        return .Forbidden;
    }

    // Group 0xd6xxxxxx / 0xd7xxxxxx: Unconditional branch (register) — forbid ERET/DRPS.
    if top8 == 0xd6 || top8 == 0xd7 {
        let opc = (insn >> 21) & 0xf;
        // opc 0=BR, 1=BLR, 2=RET, 8=BRAA/BRAB, 9=BLRAA/BLRAB, 10=RETAA/RETAB
        if opc == 0 || opc == 1 || opc == 2 || opc == 8 || opc == 9 || opc == 10 {
            return .Safe;
        }
        // opc 4=ERET, 5=DRPS, and all unallocated opcodes in 0xd6/0xd7 are forbidden.
        return .Forbidden;
    }

    return .Safe;
}

fn read_le32(code: const u8[:], off: i64) -> u32 {
    // Bound the word once. Constant indices let the native compiler fold
    // the little-endian byte assembly into one unaligned load.
    let word = code[off..off+4];
    return word[0] | ((word[1] as u32) << 8) |
           ((word[2] as u32) << 16) | ((word[3] as u32) << 24);
}

fn write_le32(code: u8[:], off: i64, w: u32) {
    code[off] = (w & 0xff) as u8;
    code[off + 1] = ((w >> 8) & 0xff) as u8;
    code[off + 2] = ((w >> 16) & 0xff) as u8;
    code[off + 3] = ((w >> 24) & 0xff) as u8;
}

// Encode AArch64 `B rel26` (PC-relative unconditional branch within [-128 MiB, +128 MiB - 4]).
fn encode_branch_rel26(from_va: u64, to_va: u64) -> u32, bool {
    if (from_va & 3) != 0 || (to_va & 3) != 0 { return 0, false; }
    if to_va >= from_va {
        let diff = to_va - from_va;
        if diff > 0x07fffffc { return 0, false; }
        return 0x14000000 | (((diff >> 2) as u32) & 0x03ffffff), true;
    }
    let diff = from_va - to_va;
    if diff > 0x08000000 { return 0, false; }
    let steps = (diff >> 2) as u32;
    let neg = (0x04000000 - steps) & 0x03ffffff;
    return 0x14000000 | neg, true;
}

// Validate an entire AArch64 executable segment and rewrite every Linux `svc #0`
// into either a fast `B fast_trampoline` (when followed by `ret` and in range) or
// `brk #0x4b00` (handled via SIGTRAP gate). Returns (patched_count, ok).
// Fails closed (ok=false) if ANY Forbidden instruction is present or length is not 4-byte aligned.
fn validate_and_patch_segment(code: u8[:], base_va: u64, fast_trampoline_va: u64) -> i64, bool {
    if (code.len & 3) != 0 || (base_va & 3) != 0 { return 0, false; }
    var patched: i64 = 0;
    var off: i64 = 0;
    while off < code.len {
        let w = read_le32(code, off);
        let cls = classify_insn(w);
        if cls == .Forbidden { return patched, false; }
        if cls == .LinuxSvc {
            var replaced = INSN_BRK_SYSCALL;
            if fast_trampoline_va != 0 && off + 8 <= code.len {
                let next_w = read_le32(code, off + 4);
                if next_w == INSN_RET {
                    let br, ok = encode_branch_rel26(base_va + (off as u64), fast_trampoline_va);
                    if ok { replaced = br; }
                }
            }
            write_le32(code, off, replaced);
            patched += 1;
        } else if cls == .ReadTpidrEl0 {
            let rt = w & 31;
            write_le32(code, off, 0xd4296400 | (rt << 5));
            patched += 1;
        } else if cls == .WriteTpidrEl0 {
            let rt = w & 31;
            write_le32(code, off, 0xd4296800 | (rt << 5));
            patched += 1;
        }
        off += 4;
    }
    return patched, true;
}
