"""Extract production Windows x86-64 SFI decoder (knix_x64_user) from windows_user_mode C for CBMC."""
from pathlib import Path
import re
import sys

source = Path(sys.argv[1]).read_text()


def unique(pattern: str) -> str:
    matches = re.findall(pattern, source, re.M | re.S)
    if len(matches) != 1:
        raise ValueError(f"expected one match for {pattern}, found {len(matches)}")
    return matches[0]


print("""#pragma once
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
typedef uint8_t k_u8;
typedef uint16_t k_u16;
typedef uint32_t k_u32;
typedef uint64_t k_u64;
typedef int64_t k_i64;
typedef int64_t *r_i64;
typedef struct { void *data; int64_t len; } sl_u8;
typedef struct { uint8_t e[4]; } a4_u8;
#define K_INLINE inline
#define K_NOINLINE
#define K_ALIGN1
#define K_E_CAPACITY 1
#define K_E_SLICE 2
#define K_MEMCPY memcpy
#define k_memcpy memcpy
#define K_UNREACHABLE(...) __CPROVER_assert(0, "unreachable")
#define k_abort(...) __CPROVER_assert(0, "capacity abort")
static int64_t checked_idx(int64_t i, int64_t n) {
    __CPROVER_assert(i >= 0 && i < n, "slice index in bounds");
    return i;
}
#define K_IDX(i, n, f, l) checked_idx((i), (n))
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
static uint8_t k_shl_u8(uint8_t a, int64_t n) { return (uint8_t)(a << (n & 7)); }
static uint8_t k_shr_u8(uint8_t a, int64_t n) { return (uint8_t)(a >> (n & 7)); }
static uint64_t k_shl_u64(uint64_t a, int64_t n) { return a << (n & 63); }
static uint64_t k_shr_u64(uint64_t a, int64_t n) { return a >> (n & 63); }
static uint64_t k_sub_u64(uint64_t a, uint64_t b) { return a - b; }
static uint64_t k_mul_u64(uint64_t a, uint64_t b) { return a * b; }
static int64_t k_shr_i64(int64_t a, int64_t n) { return a >> (n & 63); }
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
static uint8_t k_memeq(const void *a, const void *b, int64_t n) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    for (int64_t i = 0; i < n; i++) {
        if (pa[i] != pb[i]) return 0;
    }
    return 1;
}
""")

# Extract enums and structs for knix_x64_user
for ename in ("Flow", "Op", "Location"):
    sym = unique(rf"^struct (knix_x64_user_{ename}_g\d+) \{{")
    print(f"#define knix_x64_user_{ename} {sym}")
    print(unique(rf"^enum \{{\n    {sym}_[^}}]+\}};"))
    print(f"typedef struct {sym} {sym};")
    print(unique(rf"^struct {sym} \{{.*?^\}};"))
    # Emit tag macros for clean assertions in harness
    enum_txt = unique(rf"^enum \{{\n    ({sym}_[^}}]+)\}};")
    for item in re.findall(rf"({sym}_([A-Za-z0-9_]+)_g_k)", enum_txt):
        print(f"#define X64_{ename.upper()}_{item[1].upper()} {item[0]}")

for sname in ("Operand", "Instruction"):
    sym = unique(rf"^struct (knix_x64_user_{sname}_g\d+) \{{")
    print(f"#define knix_x64_user_{sname} {sym}")
    print(f"typedef struct {sym} {sym};")
    print(unique(rf"^struct {sym} \{{.*?^\}};"))

# Extract knix_x64_user_decode and its transitive pure-K callee closure from production windows_user_mode C
def_re = re.compile(
    r"^(static (?:K_INLINE |K_NOINLINE )?[\w\* ]+ ((?:k_eq_)?knix_x64_user_[A-Za-z0-9_]+)\([^\n]*\) \{.*?^\})",
    re.M | re.S,
)
all_defs = {m.group(2): m.group(1) for m in def_re.finditer(source)}
decode_syms = [s for s in all_defs if re.match(r"^knix_x64_user_decode_g\d+(?:_\d+)?$", s)]
if len(decode_syms) != 1:
    raise ValueError(f"expected one knix_x64_user_decode definition, found {decode_syms}")
root_sym = decode_syms[0]

needed = []
seen = set()
stack = [root_sym]
while stack:
    sym = stack.pop()
    if sym in seen:
        continue
    seen.add(sym)
    body = all_defs[sym]
    needed.append((sym, body))
    for callee in sorted(set(re.findall(r"\b((?:k_eq_)?knix_x64_user_[A-Za-z0-9_]+)\s*\(", body))):
        if callee in all_defs and callee not in seen:
            stack.append(callee)

# Extract pure x86-64 SFI emitter primitives (rex, modrm, pick_scratch, raw_opcode_info) from windows_user_mode C
sfi_re = re.compile(
    r"^(static (?:K_INLINE |K_NOINLINE )?[\w\* ]+ (knix_x64_sfi_(?:rex|modrm|pick_scratch|raw_opcode_info)_g\d+)\([^\n]*\) \{.*?^\})",
    re.M | re.S,
)
sfi_defs = {}
for m in sfi_re.finditer(source):
    sfi_defs[m.group(2)] = m.group(1)

sfi_list = []
for short in ("rex", "modrm", "pick_scratch", "raw_opcode_info"):
    hits = [s for s in sfi_defs if s.startswith(f"knix_x64_sfi_{short}_g")]
    if len(hits) != 1:
        raise ValueError(f"expected one knix_x64_sfi_{short} definition, found {hits}")
    sfi_list.append((short, hits[0], sfi_defs[hits[0]]))

all_body = "\n".join([b for _, b in needed] + [b for _, _, b in sfi_list])
for kf in sorted(set(re.findall(r"\bk_file\d+\b", all_body))):
    print(f'static const char {kf}[] = "{kf}";')
for ks in sorted(set(re.findall(r"\bk_str\d+\b", all_body))):
    print(unique(rf"^static const (?:uint8_t|k_u8) {ks}\[\d+\] = [^\n]+;"))

for short, sym, full in sfi_list:
    sig = full.splitlines()[0].rstrip(" {")
    print(f"{sig};")
    print(f"#define knix_x64_sfi_{short} {sym}")
    print(full)

for _, full in needed:
    sig = full.splitlines()[0].rstrip(" {")
    print(f"{sig};")

print(f"#define knix_x64_user_decode {root_sym}")
for _, full in needed:
    print(full)
