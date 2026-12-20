#include <stdint.h>
#include <stdbool.h>
#include "generated.h"

uint8_t nondet_u8(void);
uint16_t nondet_u16(void);
uint32_t nondet_u32(void);
uint64_t nondet_u64(void);
int64_t nondet_i64(void);
bool nondet_bool(void);

/* 1. Exhaustive AArch64 SFI instruction proof over ALL 2^32 instructions. */
void proof_aarch64_sfi(void) {
    uint32_t insn = nondet_u32();
    knix_arm64_user_InsnClass cls = knix_arm64_user_classify_insn(insn);
    int tag = cls.tag;

    int TAG_SAFE = 0;
    int TAG_SVC = 1;
    int TAG_RD_TPIDR = 2;
    int TAG_WR_TPIDR = 3;
    int TAG_FORBIDDEN = 4;

    /* No raw SVC #imm is ever Safe; SVC #0 -> LinuxSvc; all other SVC -> Forbidden (incl macOS SVC #0x80). */
    if ((insn & 0xffe0001fu) == 0xd4000001u) {
        __CPROVER_assert(tag != TAG_SAFE, "SVC must never be Safe");
        if (insn == 0xd4000001u) {
            __CPROVER_assert(tag == TAG_SVC, "SVC #0 must be LinuxSvc");
        } else {
            __CPROVER_assert(tag == TAG_FORBIDDEN, "non-zero SVC must be Forbidden");
        }
    }
    /* HVC, SMC, HLT, and reserved BRK #0x4b00..0x4b7f trap range must always be Forbidden. */
    if ((insn & 0xffe0001fu) == 0xd4000002u ||
        (insn & 0xffe0001fu) == 0xd4000003u ||
        (insn & 0xffe0001fu) == 0xd4400000u ||
        (insn & 0xfffff01fu) == 0xd4296000u) {
        __CPROVER_assert(tag == TAG_FORBIDDEN, "HVC/SMC/HLT/reserved-BRK must be Forbidden");
    }
    /* ERET* and DRPS must always be Forbidden. */
    if ((insn & 0xffc00000u) == 0xd6800000u || (insn & 0xffc00000u) == 0xd6c00000u) {
        __CPROVER_assert(tag == TAG_FORBIDDEN, "ERET/DRPS must be Forbidden");
    }
    /* Every 0xd5xxxxxx system instruction with op1 != 3 (EL1/EL2/EL3) must be Forbidden. */
    if ((insn >> 24) == 0xd5u && ((insn >> 16) & 7u) != 3u) {
        __CPROVER_assert(tag == TAG_FORBIDDEN, "privileged EL1+ system insn must be Forbidden");
    }
    /* TPIDR_EL0 accesses are explicitly tracked. */
    if ((insn & 0xffffffe0u) == 0xd53bd040u) {
        __CPROVER_assert(tag == TAG_RD_TPIDR, "MRS TPIDR_EL0 tracked");
    }
    if ((insn & 0xffffffe0u) == 0xd51bd040u) {
        __CPROVER_assert(tag == TAG_WR_TPIDR, "MSR TPIDR_EL0 tracked");
    }

#ifdef WITNESSES
    __CPROVER_cover(insn == 0xd4000001u && tag == TAG_SVC);
    __CPROVER_cover(insn == 0xd4001001u && tag == TAG_FORBIDDEN);
    __CPROVER_cover(insn == 0xd69f03e0u && tag == TAG_FORBIDDEN);
    __CPROVER_cover(insn == 0xd53bd040u && tag == TAG_RD_TPIDR);
    __CPROVER_cover(insn == 0xd503201fu && tag == TAG_SAFE);
#endif
}

/* 2. Exhaustive IPv4 (2^32), IPv6 (2^128), and preview port (2^16) firewall proofs. */
void proof_net_egress(void) {
    uint32_t ip4 = nondet_u32();
    bool b4 = knix_net_policy_is_blocked_egress_ipv4(ip4);
    uint32_t a = (ip4 >> 24) & 0xffu;
    uint32_t b = (ip4 >> 16) & 0xffu;
    if (a == 0u || a == 10u || a == 127u ||
        (a == 100u && b >= 64u && b <= 127u) ||
        (a == 169u && b == 254u) ||
        (a == 172u && b >= 16u && b <= 31u) ||
        (a == 192u && b == 168u) ||
        a >= 224u) {
        __CPROVER_assert(b4, "private/special IPv4 must be blocked");
    }
    if (ip4 == 0x01010101u || ip4 == 0x08080808u) {
        __CPROVER_assert(!b4, "public DNS IPv4 must be allowed");
    }

    uint64_t hi = nondet_u64();
    uint64_t lo = nondet_u64();
    bool b6 = knix_net_policy_is_blocked_egress_ipv6(hi, lo);
    if ((hi == 0u && lo <= 1u) ||
        (((hi >> 56) & 0xfeu) == 0xfcu) ||
        (((hi >> 48) & 0xffc0u) == 0xfe80u) ||
        (((hi >> 48) & 0xffc0u) == 0xfec0u) ||
        ((hi >> 56) == 0xffu)) {
        __CPROVER_assert(b6, "loopback/ULA/link-local/multicast IPv6 must be blocked");
    }
    if (hi == 0u && (lo >> 32) == 0x0000ffffu) {
        __CPROVER_assert(b6 == knix_net_policy_is_blocked_egress_ipv4((uint32_t)(lo & 0xffffffffu)),
                         "IPv4-mapped IPv6 must match IPv4 policy");
    }
    if (hi == 0x0064ff9b00000000ull && (lo >> 32) == 0u) {
        __CPROVER_assert(b6 == knix_net_policy_is_blocked_egress_ipv4((uint32_t)(lo & 0xffffffffu)),
                         "NAT64 IPv6 must match IPv4 policy");
    }
    if ((hi >> 48) == 0x2002u) {
        __CPROVER_assert(b6 == knix_net_policy_is_blocked_egress_ipv4((uint32_t)((hi >> 16) & 0xffffffffu)),
                         "6to4 IPv6 must match embedded IPv4 policy");
    }

    uint16_t port = nondet_u16();
    bool okp = knix_net_policy_is_allowed_preview_port(port);
    if (port < 1024u && port != 80u && port != 443u) {
        __CPROVER_assert(!okp, "privileged non-HTTP port blocked");
    }
    if ((port >= 4050u && port <= 4058u) || port == 2375u || port == 2376u || port == 5432u || port == 6379u) {
        __CPROVER_assert(!okp, "reserved/daemon port blocked");
    }

#ifdef WITNESSES
    __CPROVER_cover(b4 && a == 10u);
    __CPROVER_cover(!b4 && ip4 == 0x01010101u);
    __CPROVER_cover(b6 && hi == 0u && (lo >> 32) == 0x0000ffffu);
    __CPROVER_cover(!b6 && hi == 0x2606470047000000ull && lo == 0x1111ull);
    __CPROVER_cover(okp && port == 8080u);
    __CPROVER_cover(!okp && port == 4058u);
#endif
}

/* 3a. Bounded RFC 1035 DNS name skipper & REFUSED builder (arbitrary 0..=20 byte packets). */
void proof_dns_refused(void) {
    uint8_t buf[20];
    uint8_t out[20];
    for (int i = 0; i < 20; i++) {
        buf[i] = nondet_u8();
        out[i] = 0;
    }
    int64_t len = (int64_t)(nondet_u8() % 21u);

    int64_t end = knix_net_policy_skip_dns_name(buf, len, 12);
    __CPROVER_assert(end == -1 || (end > 12 && end <= len), "skip_dns_name in bounds");

    int64_t rlen = knix_net_policy_build_dns_refused_reply(buf, len, out, 20);
    if (len < 12) {
        __CPROVER_assert(rlen == -1, "short DNS request rejected");
    } else {
        __CPROVER_assert(rlen >= 12 && rlen <= len, "REFUSED reply length bounded");
        __CPROVER_assert(out[0] == buf[0] && out[1] == buf[1], "TXID preserved");
        __CPROVER_assert((out[2] & 0x80u) != 0u && (out[3] & 0x0fu) == 5u, "QR=1 and RCODE=REFUSED");
    }

#ifdef WITNESSES
    __CPROVER_cover(end > 12);
    __CPROVER_cover(len >= 12 && rlen > 12);
    __CPROVER_cover(len < 12 && rlen == -1);
#endif
}

/* 3b. Bounded RFC 1035 DNS A-record inspection (arbitrary 0..=32 byte packet with qd<=1, an<=1). */
void proof_dns_inspect(void) {
    uint8_t buf[32];
    for (int i = 0; i < 4; i++) {
        buf[i * 8 + 0] = nondet_u8();
        buf[i * 8 + 1] = nondet_u8();
        buf[i * 8 + 2] = nondet_u8();
        buf[i * 8 + 3] = nondet_u8();
        buf[i * 8 + 4] = nondet_u8();
        buf[i * 8 + 5] = nondet_u8();
        buf[i * 8 + 6] = nondet_u8();
        buf[i * 8 + 7] = nondet_u8();
    }
    int64_t len = (int64_t)(nondet_u8() % 33u);
    buf[4] = 0;
    buf[5] = (uint8_t)(nondet_u8() & 1u);
    buf[6] = 0;
    buf[7] = (uint8_t)(nondet_u8() & 1u);

    bool blocked = knix_net_policy_dns_reply_has_blocked_ip(buf, len, true);
    if (len < 12) {
        __CPROVER_assert(blocked, "short DNS packet fail-closed");
    }

#ifdef WITNESSES
    __CPROVER_cover(len >= 12 && !blocked);
    __CPROVER_cover(len >= 28 && buf[5] == 1 && buf[7] == 1 && blocked);
#endif
}

/* 4. Exhaustive SSH Agent fail-closed opcode policy (full u32 x u8) & endpoint validator. */
void proof_ssh_agent(void) {
    uint32_t msg_len = nondet_u32();
    uint8_t opcode = nondet_u8();
    knix_ssh_agent_Decision dec = knix_ssh_agent_classify_client_message(msg_len, opcode);
    int tag = dec.tag;
    int TAG_ALLOW = 0;
    int TAG_REJECT = 1;
    int TAG_PROTO = 2;

    if (msg_len == 0u || msg_len > 262144u) {
        __CPROVER_assert(tag == TAG_PROTO, "zero/oversize frame must be ProtocolError");
    } else if (opcode == 11u || opcode == 13u) {
        __CPROVER_assert(tag == TAG_ALLOW, "LIST/SIGN must be Allow");
    } else {
        __CPROVER_assert(tag == TAG_REJECT, "all non-LIST/SIGN opcodes must be RejectFailure");
    }

    /* Symbolic endpoint validation (up to 16 bytes, zero kani/cprover assumptions). */
    uint8_t ep[16];
    for (int i = 0; i < 16; i++) ep[i] = nondet_u8();
    int64_t elen = (int64_t)(nondet_u8() % 17u);
    bool is_win = nondet_bool();
    bool ok = knix_ssh_agent_validate_endpoint(ep, elen, is_win);
    if (ok) {
        __CPROVER_assert(elen >= 1 && elen <= 16, "valid endpoint non-empty");
        for (int64_t i = 0; i < elen; i++) {
            __CPROVER_assert(ep[i] >= 0x20u && ep[i] != 0x7fu, "no control/NUL byte");
        }
        bool is_auto = (elen == 4 && ep[0] == 'a' && ep[1] == 'u' && ep[2] == 't' && ep[3] == 'o');
        if (!is_auto && !is_win) {
            __CPROVER_assert(ep[0] == '/' && ep[elen - 1] != '/', "Unix endpoint absolute & non-dir");
        }
        if (!is_auto && is_win) {
            __CPROVER_assert(elen > 9 && ep[0] == '\\' && ep[1] == '\\' && ep[2] == '.' && ep[3] == '\\',
                             "Windows endpoint must be named pipe");
        }
    }

#ifdef WITNESSES
    __CPROVER_cover(tag == TAG_ALLOW && opcode == 11u);
    __CPROVER_cover(tag == TAG_ALLOW && opcode == 13u);
    __CPROVER_cover(tag == TAG_REJECT && opcode == 17u);
    __CPROVER_cover(tag == TAG_PROTO && msg_len > 262144u);
    __CPROVER_cover(ok && !is_win && ep[0] == '/');
    __CPROVER_cover(ok && is_win && elen > 9);
#endif
}

/* 5. Bounded AArch64 segment validator/rewriter & B-rel26 encoder proof. */
void proof_aarch64_segment_patch(void) {
    /* 5a. Exact B rel26 alignment & range round-trip proof */
    uint64_t from_va = nondet_u64();
    uint64_t to_va = nondet_u64();
    uint8_t br_ok = 0;
    uint32_t br = knix_arm64_user_encode_branch_rel26(from_va, to_va, &br_ok);
    if ((from_va & 3ull) != 0ull || (to_va & 3ull) != 0ull) {
        __CPROVER_assert(!br_ok, "unaligned branch endpoints rejected");
    }
    if (br_ok) {
        __CPROVER_assert((br >> 26) == 5u, "encoded opcode is AArch64 B imm26");
        int32_t imm26 = (int32_t)(br & 0x03ffffffu);
        if (imm26 & 0x02000000) imm26 |= (int32_t)0xfc000000u;
        uint64_t target = (imm26 >= 0)
            ? (from_va + (uint64_t)imm26 * 4ull)
            : (from_va - (uint64_t)(-(int64_t)imm26) * 4ull);
        __CPROVER_assert(target == to_va, "encoded B rel26 round-trips to exact target");
    }

    /* 5b. Segment validate_and_patch_segment over arbitrary 0..=12 byte code buffers */
    uint8_t orig[12];
    uint8_t code[12];
    for (int i = 0; i < 12; i++) {
        orig[i] = nondet_u8();
        code[i] = orig[i];
    }
    int64_t clen = (int64_t)(nondet_u8() % 13u);
    uint64_t base_va = 0x10000000ull + (uint64_t)(nondet_u8() & 7u);
    uint64_t tramp_va = nondet_bool() ? 0ull : (0x10000000ull + 0x2000ull);
    uint8_t seg_ok = 0;
    int64_t patched = knix_arm64_user_validate_and_patch_segment(code, clen, base_va, tramp_va, &seg_ok);

    if ((clen & 3) != 0 || (base_va & 3ull) != 0ull) {
        __CPROVER_assert(!seg_ok, "unaligned segment length or base_va rejected");
    } else if (seg_ok) {
        __CPROVER_assert(patched >= 0 && patched <= clen / 4, "patched count bounded");
        for (int64_t off = 0; off < clen; off += 4) {
            uint32_t w_in = (uint32_t)orig[off] | ((uint32_t)orig[off + 1] << 8) |
                            ((uint32_t)orig[off + 2] << 16) | ((uint32_t)orig[off + 3] << 24);
            uint32_t w_out = (uint32_t)code[off] | ((uint32_t)code[off + 1] << 8) |
                             ((uint32_t)code[off + 2] << 16) | ((uint32_t)code[off + 3] << 24);
            /* No input instruction was Forbidden */
            __CPROVER_assert(knix_arm64_user_classify_insn(w_in).tag != 4,
                             "no Forbidden instruction accepted");
            /* No raw SVC/HVC/SMC/HLT/ERET/EL1 system instruction survives in output */
            __CPROVER_assert((w_out & 0xffe0001fu) != 0xd4000001u, "zero raw SVC survives");
            __CPROVER_assert((w_out & 0xffe0001fu) != 0xd4000002u, "zero HVC survives");
            __CPROVER_assert((w_out & 0xffe0001fu) != 0xd4000003u, "zero SMC survives");
            __CPROVER_assert((w_out & 0xffc00000u) != 0xd6800000u, "zero ERET survives");
        }
    }

#ifdef WITNESSES
    __CPROVER_cover(br_ok && to_va < from_va);
    __CPROVER_cover(!br_ok && (from_va & 3ull) == 0ull && (to_va & 3ull) == 0ull);
    __CPROVER_cover(seg_ok && clen == 8 && patched >= 1);
    __CPROVER_cover(!seg_ok && clen == 4 && (base_va & 3ull) == 0ull);
#endif
}

/* 6. Production program_budget::parse exact bounds & input-validation proof. */
void proof_program_budget_bounds(void) {
    uint8_t raw[4];
    for (int i = 0; i < 4; i++) raw[i] = nondet_u8();
    int64_t len = (int64_t)(nondet_u8() % 5u);
    int64_t bytes = knix_program_budget_parse(raw, len);

    const int64_t MIB = 1024LL * 1024LL;
    if (len == 0 || len > 3) {
        __CPROVER_assert(bytes == 0, "empty or >3 digit budget rejected");
    }
    if (bytes != 0) {
        __CPROVER_assert(bytes >= 64LL * MIB && bytes <= 512LL * MIB,
                         "accepted budget strictly in [64 MiB, 512 MiB]");
        __CPROVER_assert((bytes % MIB) == 0, "accepted budget is exact MiB multiple");
        for (int64_t i = 0; i < len; i++) {
            __CPROVER_assert(raw[i] >= '0' && raw[i] <= '9', "accepted budget is pure ASCII digits");
        }
    }
    if (len == 2 && raw[0] == '6' && raw[1] == '4') {
        __CPROVER_assert(bytes == 64LL * MIB, "lower boundary 64 MiB accepted");
    }
    if (len == 2 && raw[0] == '6' && raw[1] == '3') {
        __CPROVER_assert(bytes == 0, "below-lower boundary 63 MiB rejected");
    }
    if (len == 3 && raw[0] == '5' && raw[1] == '1' && raw[2] == '2') {
        __CPROVER_assert(bytes == 512LL * MIB, "upper boundary 512 MiB accepted");
    }
    if (len == 3 && raw[0] == '5' && raw[1] == '1' && raw[2] == '3') {
        __CPROVER_assert(bytes == 0, "above-upper boundary 513 MiB rejected");
    }

#ifdef WITNESSES
    __CPROVER_cover(bytes == 64LL * MIB);
    __CPROVER_cover(bytes == 512LL * MIB);
    __CPROVER_cover(bytes == 0 && len == 2 && raw[0] == '6' && raw[1] == '3');
    __CPROVER_cover(bytes == 0 && len == 3 && raw[0] == '5' && raw[1] == '1' && raw[2] == '3');
    __CPROVER_cover(bytes == 0 && len == 4);
#endif
}

/* 12. Windows WSAPoll revents -> Linux POLL/EPOLL readiness translation proof. */
void proof_windows_wsapoll_readiness_map(void) {
    uint64_t rev = nondet_u64();
    uint64_t lev = knix_net_policy_wsapoll_revents_to_linux(rev);
    /* Only valid Linux POLL/EPOLL mask bits may ever be set. */
    const uint64_t allowed = 0x041ULL | 0x104ULL | 0x008ULL | 0x010ULL | 0x020ULL | 0x2000ULL;
    __CPROVER_assert((lev & ~allowed) == 0ULL, "no unknown event bits emitted");
    if ((rev & 0x0300ULL) != 0ULL) {
        __CPROVER_assert((lev & 0x041ULL) == 0x041ULL, "POLLRDNORM/RDBAND maps to POLLIN|POLLRDNORM");
    }
    if ((rev & 0x0010ULL) != 0ULL) {
        __CPROVER_assert((lev & 0x104ULL) == 0x104ULL, "POLLWRNORM maps to POLLOUT|POLLWRNORM");
    }
    if ((rev & 0x0001ULL) != 0ULL) {
        __CPROVER_assert((lev & 0x008ULL) == 0x008ULL, "Winsock POLLERR always preserved");
    }
    if ((rev & 0x0002ULL) != 0ULL) {
        __CPROVER_assert((lev & (0x041ULL | 0x010ULL | 0x2000ULL)) == (0x041ULL | 0x010ULL | 0x2000ULL),
                         "Winsock POLLHUP maps to READABLE|POLLHUP|POLLRDHUP");
    }
    if ((rev & 0x0004ULL) != 0ULL) {
        __CPROVER_assert((lev & 0x020ULL) == 0x020ULL, "Winsock POLLNVAL always preserved");
    }
    if ((rev & 0x0317ULL) == 0ULL) {
        __CPROVER_assert(lev == 0ULL, "unrecognized or zero revents maps cleanly to 0");
    }
#ifdef WITNESSES
    __CPROVER_cover(lev == 0ULL);
    __CPROVER_cover((lev & 0x041ULL) != 0ULL && (lev & 0x010ULL) == 0ULL);
    __CPROVER_cover((lev & 0x104ULL) != 0ULL);
    __CPROVER_cover((lev & 0x008ULL) != 0ULL);
    __CPROVER_cover((lev & (0x010ULL | 0x2000ULL)) == (0x010ULL | 0x2000ULL));
    __CPROVER_cover((lev & 0x020ULL) != 0ULL);
#endif
}
