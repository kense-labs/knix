/* Dual-mode libFuzzer / standalone ASan+UBSan fuzzer for knix security parsers & SFI rewriter.
 * Targets exact K-generated C extracted from knix:
 *   - AArch64 SFI classify_insn, encode_branch_rel26, validate_and_patch_segment
 *   - RFC 1035 DNS name skipper, A/AAAA private-IP inspector, REFUSED reply builder
 *   - IPv4/IPv6 egress firewall & preview port guard
 *   - SSH Agent frame classifier & cross-OS endpoint validator
 */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Map CBMC assertions in generated.h to standard runtime asserts under ASan+UBSan. */
#define __CPROVER_assert(cond, msg) assert((cond) && (msg))
#include "generated.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;
    uint8_t sel = data[0] & 3u;
    const uint8_t *buf = data + 1;
    size_t len = size - 1;

    if (sel == 0) {
        /* 1. AArch64 SFI segment validator & B rel26 encoder */
        uint8_t work[256];
        size_t n = len > sizeof(work) ? sizeof(work) : len;
        if (n > 0) memcpy(work, buf, n);
        uint64_t base_va = 0x10000000ull;
        uint64_t tramp_va = 0x10004000ull;
        if (len >= 16) {
            uint64_t a, b;
            memcpy(&a, buf, 8);
            memcpy(&b, buf + 8, 8);
            uint8_t brok = 0;
            uint32_t br = knix_arm64_user_encode_branch_rel26(a, b, &brok);
            if ((a & 3ull) != 0 || (b & 3ull) != 0) assert(!brok);
            if (brok) {
                int32_t imm26 = (int32_t)(br & 0x03ffffffu);
                if (imm26 & 0x02000000) imm26 |= (int32_t)0xfc000000u;
                uint64_t tgt = imm26 >= 0 ? (a + (uint64_t)imm26 * 4ull) : (a - (uint64_t)(-(int64_t)imm26) * 4ull);
                assert(tgt == b);
            }
        }
        uint8_t ok = 0;
        int64_t patched = knix_arm64_user_validate_and_patch_segment(work, (int64_t)n, base_va, tramp_va, &ok);
        if ((n & 3u) != 0) assert(!ok);
        if (ok) {
            assert(patched >= 0 && patched <= (int64_t)(n / 4));
            for (size_t off = 0; off < n; off += 4) {
                uint32_t w = (uint32_t)work[off] | ((uint32_t)work[off + 1] << 8) |
                             ((uint32_t)work[off + 2] << 16) | ((uint32_t)work[off + 3] << 24);
                assert((w & 0xffe0001fu) != 0xd4000001u); /* zero raw SVC */
                assert((w & 0xffe0001fu) != 0xd4000002u); /* zero HVC */
                assert((w & 0xffe0001fu) != 0xd4000003u); /* zero SMC */
                assert((w & 0xffc00000u) != 0xd6800000u); /* zero ERET */
            }
        }
    } else if (sel == 1) {
        /* 2. RFC 1035 DNS parser, private-IP inspector, and REFUSED builder */
        uint8_t copy[512];
        uint8_t out[512];
        size_t n = len > sizeof(copy) ? sizeof(copy) : len;
        if (n > 0) memcpy(copy, buf, n);
        memset(out, 0, sizeof(out));

        int64_t end = knix_net_policy_skip_dns_name(copy, (int64_t)n, 12);
        assert(end == -1 || (end > 12 && end <= (int64_t)n));

        int64_t rlen = knix_net_policy_build_dns_refused_reply(copy, (int64_t)n, out, (int64_t)sizeof(out));
        if (n < 12) {
            assert(rlen == -1);
        } else {
            assert(rlen >= 12 && rlen <= (int64_t)n);
            assert(out[0] == copy[0] && out[1] == copy[1]);
            assert((out[2] & 0x80u) != 0u && (out[3] & 0x0fu) == 5u);
        }

        bool blk = knix_net_policy_dns_reply_has_blocked_ip(copy, (int64_t)n, true);
        if (n < 12) assert(blk);
    } else if (sel == 2) {
        /* 3. SSH Agent opcode policy & endpoint validator */
        uint32_t mlen = 0;
        uint8_t op = 0;
        if (len >= 5) {
            memcpy(&mlen, buf, 4);
            op = buf[4];
        }
        knix_ssh_agent_Decision dec = knix_ssh_agent_classify_client_message(mlen, op);
        if (mlen == 0 || mlen > 262144u) assert(dec.tag == 2);
        else if (op == 11u || op == 13u) assert(dec.tag == 0);
        else assert(dec.tag == 1);

        uint8_t ep[256];
        size_t n = len > sizeof(ep) ? sizeof(ep) : len;
        if (n > 0) memcpy(ep, buf, n);
        bool ok_u = knix_ssh_agent_validate_endpoint(ep, (int64_t)n, false);
        bool ok_w = knix_ssh_agent_validate_endpoint(ep, (int64_t)n, true);
        if (ok_u) {
            assert(n >= 1);
            for (size_t i = 0; i < n; i++) assert(ep[i] >= 0x20u && ep[i] != 0x7fu);
        }
        if (ok_w) {
            assert(n >= 4);
            for (size_t i = 0; i < n; i++) assert(ep[i] >= 0x20u && ep[i] != 0x7fu);
        }
    } else {
        /* 4. IPv4 / IPv6 egress firewall consistency */
        if (len >= 4) {
            uint32_t ip4;
            memcpy(&ip4, buf, 4);
            bool b4 = knix_net_policy_is_blocked_egress_ipv4(ip4);
            /* IPv4-mapped IPv6 MUST match IPv4 policy */
            bool b6 = knix_net_policy_is_blocked_egress_ipv6(0ull, 0x0000ffff00000000ull | (uint64_t)ip4);
            assert(b4 == b6);
            /* NAT64 64:ff9b::/96 MUST match IPv4 policy */
            bool bnat = knix_net_policy_is_blocked_egress_ipv6(0x0064ff9b00000000ull, (uint64_t)ip4);
            assert(b4 == bnat);
        }
        if (len >= 2) {
            uint16_t port;
            memcpy(&port, buf, 2);
            bool okp = knix_net_policy_is_allowed_preview_port(port);
            if (port < 1024u && port != 80u && port != 443u) assert(!okp);
        }
    }
    return 0;
}

#ifdef STANDALONE_FUZZER
static uint64_t rng_state = 0x9e3779b97f4a7c15ull;
static uint64_t next_u64(void) {
    uint64_t x = rng_state;
    x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
    rng_state = x;
    return x * 0x2545f4914f6cdd1dull;
}

int main(int argc, char **argv) {
    int iters = (argc > 1) ? atoi(argv[1]) : 50000;
    if (iters <= 0) iters = 50000;

    /* Structured adversarial seeds */
    const uint8_t seeds[][32] = {
        {0, 0x01, 0x00, 0x00, 0xd4, 0xc0, 0x03, 0x5f, 0xd6}, /* svc #0; ret */
        {0, 0x01, 0x10, 0x00, 0xd4, 0x1f, 0x20, 0x03, 0xd5}, /* svc #0x80; nop */
        {0, 0x40, 0xd0, 0x3b, 0xd5, 0x40, 0xd0, 0x1b, 0xd5}, /* mrs/msr tpidr_el0 */
        {1, 0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
            0x01, 'a', 0x00, 0x00, 0x01, 0x00, 0x01, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0,0,0,1, 0,4},
        {2, 0x01, 0x00, 0x00, 0x00, 17, '/', 't', 'm', 'p', '/', 'a'},
        {3, 127, 0, 0, 1, 0x00, 0x16},
    };
    for (size_t s = 0; s < sizeof(seeds) / sizeof(seeds[0]); s++) {
        LLVMFuzzerTestOneInput(seeds[s], sizeof(seeds[s]));
    }

    uint8_t buf[520];
    for (int i = 0; i < iters; i++) {
        size_t sz = (size_t)(next_u64() % 280u) + 1u;
        for (size_t j = 0; j < sz; j++) buf[j] = (uint8_t)(next_u64() & 0xffu);
        buf[0] = (uint8_t)(i & 3);
        /* Inject interesting patterns on 25% of iterations */
        if ((i & 3) == 0 && sz >= 9) {
            buf[1] = 0x01; buf[2] = 0x00; buf[3] = 0x00; buf[4] = 0xd4; /* svc #0 */
        } else if ((i & 3) == 1 && sz >= 20) {
            buf[5] = 0; buf[6] = (uint8_t)(next_u64() & 3u);
            buf[7] = 0; buf[8] = (uint8_t)(next_u64() & 3u);
        }
        LLVMFuzzerTestOneInput(buf, sz);
    }
    printf("KNIX_FUZZ_REGRESSION_PASSED (%d iterations, ASan+UBSan)\n", iters);
    return 0;
}
#endif
