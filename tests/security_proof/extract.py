"""Extract pure-K security policy & AArch64 SFI functions from K-generated C for CBMC."""
from pathlib import Path
import re
import sys

source = Path(sys.argv[1]).read_text()


def unique(pattern):
    matches = re.findall(pattern, source, re.M | re.S)
    if len(matches) != 1:
        raise ValueError(f"expected one match for {pattern}, found {len(matches)}")
    return matches[0]


print("""
#include <stdint.h>
#include <stdbool.h>
typedef uint8_t k_u8;
typedef uint16_t k_u16;
typedef uint32_t k_u32;
typedef uint64_t k_u64;
typedef int64_t k_i64;
typedef struct { void *data; int64_t len; } k_slice_u8;
#define K_INLINE inline
#define K_UNREACHABLE(...) __CPROVER_assert(0, "unreachable")
#define k_abort(...) __CPROVER_assert(0, "capacity abort")
static int64_t checked_idx(int64_t i, int64_t n) {
    __CPROVER_assert(i >= 0 && i < n, "slice index in bounds");
    return i;
}
#define K_IDX(i, n, f, l) checked_idx((i), (n))
#define K_BOUNDS(i, n, ...) do { __CPROVER_assert((i) >= 0 && (i) < (n), "bounds"); } while (0)
static uint64_t checked_range_u(uint64_t v, uint64_t hi) {
    __CPROVER_assert(v <= hi, "unsigned conversion in range");
    return v;
}
#define K_RANGE_U(v, hi, ...) checked_range_u((v), (hi))
static int64_t checked_range_s(int64_t v, int64_t lo, int64_t hi) {
    __CPROVER_assert(v >= lo && v <= hi, "signed conversion in range");
    return v;
}
#define K_RANGE(v, lo, hi, ...) checked_range_s((v), (lo), (hi))
static uint8_t k_sub_u8(uint8_t a, uint8_t b) { return (uint8_t)(a - b); }
static uint32_t k_sub_u32(uint32_t a, uint32_t b) { return a - b; }
static uint16_t k_shl_u16(uint16_t a, int64_t n) { return (uint16_t)(a << (n & 15)); }
static uint32_t k_shl_u32(uint32_t a, int64_t n) { return a << (n & 31); }
static uint32_t k_shr_u32(uint32_t a, int64_t n) { return a >> (n & 31); }
static uint64_t k_shl_u64(uint64_t a, int64_t n) { return a << (n & 63); }
static uint64_t k_shr_u64(uint64_t a, int64_t n) { return a >> (n & 63); }
static uint64_t k_add_u64(uint64_t a, uint64_t b) { return a + b; }
static uint64_t k_sub_u64(uint64_t a, uint64_t b) { return a - b; }
static int64_t k_shl_i64(int64_t a, int64_t n) { return (int64_t)((uint64_t)a << (n & 63)); }
static int64_t k_add_i64(int64_t a, int64_t b, const char *f, int l) {
    (void)f; (void)l;
    __int128 r = (__int128)a + (__int128)b;
    __CPROVER_assert(r >= INT64_MIN && r <= INT64_MAX, "i64 add overflow");
    return (int64_t)r;
}
static int64_t k_sub_i64(int64_t a, int64_t b, const char *f, int l) {
    (void)f; (void)l;
    __int128 r = (__int128)a - (__int128)b;
    __CPROVER_assert(r >= INT64_MIN && r <= INT64_MAX, "i64 sub overflow");
    return (int64_t)r;
}
static int64_t k_mul_i64(int64_t a, int64_t b, const char *f, int l) {
    (void)f; (void)l;
    __int128 r = (__int128)a * (__int128)b;
    __CPROVER_assert(r >= INT64_MIN && r <= INT64_MAX, "i64 mul overflow");
    return (int64_t)r;
}
static int64_t k_div_i64(int64_t a, int64_t b, const char *f, int l) {
    (void)f; (void)l;
    __CPROVER_assert(b != 0, "i64 div by zero");
    return a / b;
}
#define K_E_SLICE 2
""")

# Extract enums for Decision and InsnClass
for sym_prefix in ("knix_ssh_agent_Decision", "knix_arm64_user_InsnClass"):
    sym = unique(rf"^struct ({sym_prefix}_g\d+) \{{")
    print(f"#define {sym_prefix} {sym}")
    print(unique(rf"^enum \{{\n    {sym}_[^}}]+\}};"))
    print(f"typedef struct {sym} {sym};")
    print(unique(rf"^struct {sym} \{{.*?^\}};"))

FUNCS = [
    "knix_net_policy_is_blocked_egress_ipv4",
    "knix_net_policy_is_blocked_egress_ipv6",
    "knix_net_policy_is_allowed_preview_port",
    "knix_net_policy_read_be16",
    "knix_net_policy_read_be32",
    "knix_net_policy_read_be64",
    "knix_net_policy_skip_dns_name",
    "knix_net_policy_dns_reply_has_blocked_ip",
    "knix_net_policy_build_dns_refused_reply",
    "knix_net_policy_wsapoll_revents_to_linux",
    "knix_ssh_agent_is_ascii_space",
    "knix_ssh_agent_classify_client_message",
    "knix_ssh_agent_validate_endpoint",
    "knix_arm64_user_classify_insn",
    "k_eq_knix_arm64_user_InsnClass",
    "knix_arm64_user_read_le32",
    "knix_arm64_user_write_le32",
    "knix_arm64_user_encode_branch_rel26",
    "knix_arm64_user_validate_and_patch_segment",
    "knix_program_budget_parse",
]

body_parts = []
for name in FUNCS:
    m = re.findall(rf"^(static (?:K_INLINE )?[\w\* ]+ ({name}_g\d+)\([^\n]*\) \{{.*?^\}})", source, re.M | re.S)
    if len(m) != 1:
        raise ValueError(f"expected one definition for {name}, found {len(m)}")
    full, sym = m[0]
    body_parts.append((name, sym, full))

all_text = "\n".join(x[2] for x in body_parts)
# Emit any k_fileN constants referenced inside the extracted functions
for kf in sorted(set(re.findall(r"\bk_file\d+\b", all_text))):
    print(f'static const char {kf}[] = "{kf}";')
# Emit any slice struct types referenced (e.g. s_u8)
for st in sorted(set(re.findall(r"\b(sl_u8|k_slice_\w+)\b", all_text))):
    m = re.findall(rf"^typedef struct \{{[^\n]+\}} {st};", source, re.M)
    if m:
        print(m[0])

for name, sym, full in body_parts:
    print(f"#define {name} {sym}")
    print(full)
