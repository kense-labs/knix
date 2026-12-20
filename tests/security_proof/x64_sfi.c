#include <stdint.h>
#include <stdbool.h>
#include "x64_sfi_generated.h"

uint8_t nondet_u8(void);
int64_t nondet_i64(void);

#ifdef WITNESSES
#define WITNESS(cond) __CPROVER_cover(cond)
#else
#define WITNESS(cond) ((void)0)
#endif

/* Theorem 1: Total memory/bounds/overflow safety & SFI interception invariants
 * over ALL symbolic x86-64 byte sequences up to 15 bytes (architectural max). */
void proof_x64_sfi_decode_safety(void) {
    uint8_t code[15];
    for (int i = 0; i < 15; i++) code[i] = nondet_u8();
    int64_t len = nondet_i64();
    __CPROVER_assume(len >= 0 && len <= 15);

    knix_x64_user_Instruction insn = knix_x64_user_decode(code, len);

    /* 1. Strict length bound: never negative, never reads past slice. */
    __CPROVER_assert(insn.length_g >= 0 && insn.length_g <= len,
                     "decoded instruction length within input slice");

    if (insn.length_g > 0) {
        /* 2. Every memory operand (dst or src) MUST be intercepted by SFI. */
        if (insn.dst_g.location_g.tag == X64_LOCATION_MEMORY ||
            insn.src_g.location_g.tag == X64_LOCATION_MEMORY) {
            __CPROVER_assert(insn.intercept_g == 1,
                             "memory operand must be intercepted by SFI");
        }

        /* 3. Sensitive control transfers & traps MUST be intercepted. */
        uint32_t fl = insn.flow_g.tag;
        if (fl == X64_FLOW_SYSCALL || fl == X64_FLOW_INDIRECTJUMP ||
            fl == X64_FLOW_INDIRECTCALL || fl == X64_FLOW_RETURN ||
            fl == X64_FLOW_CALL || fl == X64_FLOW_FAULT) {
            __CPROVER_assert(insn.intercept_g == 1,
                             "syscall/indirect/return/call/fault must be intercepted");
        }
    }

    /* 4. Specific privileged / legacy escape instructions MUST be rejected or trapped. */
    if (len >= 2 && code[0] == 0xcd) {
        /* int N (including int 0x80) must never be admitted */
        __CPROVER_assert(insn.length_g == 0, "int N (0xcd) rejected");
    }
    if (len >= 2 && code[0] == 0x0f && code[1] == 0x05) {
        /* syscall must decode as intercepted Syscall */
        __CPROVER_assert(insn.length_g == 2 &&
                         insn.flow_g.tag == X64_FLOW_SYSCALL &&
                         insn.intercept_g == 1,
                         "syscall always intercepted as Flow.Syscall");
    }
    if (len >= 2 && code[0] == 0x0f &&
        (code[1] == 0x34 || code[1] == 0x35 || code[1] == 0x01 || code[1] == 0x07)) {
        /* sysenter, sysexit, vmcall/swapgs/lgdt, sysret must never be admitted */
        __CPROVER_assert(insn.length_g == 0, "privileged 0x0f opcodes rejected");
    }
    if (len >= 1 && (code[0] == 0xfa || code[0] == 0xfb ||
                     code[0] == 0xe4 || code[0] == 0xe6 ||
                     code[0] == 0xec || code[0] == 0xee)) {
        /* cli, sti, in, out must never be admitted */
        __CPROVER_assert(insn.length_g == 0, "privileged port/interrupt opcodes rejected");
    }

    WITNESS(insn.length_g == 0);
    WITNESS(insn.length_g > 0 && insn.intercept_g == 0);
    WITNESS(insn.length_g > 0 && insn.flow_g.tag == X64_FLOW_SYSCALL);
    WITNESS(insn.length_g > 0 && insn.dst_g.location_g.tag == X64_LOCATION_MEMORY);
}

uint64_t nondet_u64(void);
bool nondet_bool(void);

/* Theorem 2: Production x86-64 SFI emitter primitives (rex/modrm/pick_scratch/raw_opcode_info)
 * are total, bit-exact, never clobber Win64 RSP (reg 4) or avoid-regs, and never read OOB. */
void proof_x64_sfi_encoding_invariants(void) {
    bool w = nondet_bool();
    bool r = nondet_bool();
    bool x = nondet_bool();
    bool b = nondet_bool();
    uint8_t rv = knix_x64_sfi_rex(w, r, x, b);
    __CPROVER_assert((rv & 0xf0u) == 0x40u, "REX high nibble strictly 0x4");
    __CPROVER_assert(((rv >> 3) & 1u) == (w ? 1u : 0u), "REX.W exact");
    __CPROVER_assert(((rv >> 2) & 1u) == (r ? 1u : 0u), "REX.R exact");
    __CPROVER_assert(((rv >> 1) & 1u) == (x ? 1u : 0u), "REX.X exact");
    __CPROVER_assert((rv & 1u) == (b ? 1u : 0u), "REX.B exact");

    uint8_t mod_b = nondet_u8();
    uint8_t reg_b = nondet_u8();
    uint8_t rm_b = nondet_u8();
    uint8_t mrm = knix_x64_sfi_modrm(mod_b, reg_b, rm_b);
    __CPROVER_assert(((mrm >> 6) & 3u) == (mod_b & 3u), "ModRM.mod isolated");
    __CPROVER_assert(((mrm >> 3) & 7u) == (reg_b & 7u), "ModRM.reg isolated");
    __CPROVER_assert((mrm & 7u) == (rm_b & 7u), "ModRM.rm isolated");

    int64_t a0 = (int64_t)(nondet_u8() % 17u) - 1;
    int64_t a1 = (int64_t)(nondet_u8() % 17u) - 1;
    int64_t a2 = (int64_t)(nondet_u8() % 17u) - 1;
    uint8_t scr = knix_x64_sfi_pick_scratch(a0, a1, a2);
    __CPROVER_assert(scr < 16u && scr != 4u, "scratch register is valid GPR and NEVER Win64 RSP (4)");
    __CPROVER_assert((int64_t)scr != a0 && (int64_t)scr != a1 && (int64_t)scr != a2,
                     "scratch register never collides with avoid0/avoid1/avoid2");

    uint8_t raw[15];
    for (int i = 0; i < 15; i++) raw[i] = nondet_u8();
    int64_t rlen = (int64_t)(nondet_u8() % 16u);
    uint8_t clobbers = 0, hw_fault = 0;
    uint8_t reads = knix_x64_sfi_raw_opcode_info(raw, rlen, &clobbers, &hw_fault);
    __CPROVER_assert(reads <= 1u && clobbers <= 1u && hw_fault <= 1u,
                     "raw_opcode_info returns clean booleans");
    if (rlen == 0) {
        __CPROVER_assert(reads == 1u && clobbers == 0u && hw_fault == 0u,
                         "empty slice fail-closed assumes flags live");
    }
    if (rlen == 2 && raw[0] == 0xf7u && raw[1] == 0xf0u) {
        __CPROVER_assert(hw_fault == 1u, "div r32 (0xf7 0xf0) flagged may_hw_fault");
    }

    WITNESS(rv == 0x48u);
    WITNESS(rv == 0x4fu);
    WITNESS(scr == 11u);
    WITNESS(reads == 1u && rlen == 0);
    WITNESS(hw_fault == 1u);
}
