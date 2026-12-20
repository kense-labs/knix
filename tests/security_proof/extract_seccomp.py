"""Extract production Linux seccomp-bpf compiler (knix_seccomp) from bootstrap.c for CBMC."""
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
#define K_INLINE inline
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
static uint64_t k_shr_u64(uint64_t a, int64_t n) { return a >> (n & 63); }
static int64_t k_add_i64(int64_t a, int64_t b, const char *f, int l) {
    (void)f; (void)l;
    return a + b;
}
""")

# Extract seccomp structs and container typedefs
for struct_name in ("Instruction", "LinuxAbi", "Window"):
    sym = unique(rf"^struct (knix_seccomp_{struct_name}_g\d+) \{{")
    print(f"#define knix_seccomp_{struct_name} {sym}")
    print(f"typedef struct {sym} {sym};")
    print(unique(rf"^struct {sym} \{{.*?^\}};"))
    print(f"typedef {sym} *r_{sym};")

for td_pat in (
    r"^typedef struct \{ [^\n]+ \} l512_knix_seccomp_Instruction_g\d+;",
    r"^typedef l512_knix_seccomp_Instruction_g\d+ \*r_l512_knix_seccomp_Instruction_g\d+[^;]*;",
    r"^typedef struct \{ [^\n]+ \} sl_knix_seccomp_Window_g\d+;",
    r"^typedef struct \{ [^\n]+ \} sl_knix_seccomp_Instruction_g\d+;",
    r"^typedef struct \{ [^\n]+ \} a10_knix_seccomp_Instruction_g\d+;",
    r"^typedef struct \{ [^\n]+ \} a12_knix_seccomp_Instruction_g\d+;",
    r"^typedef struct \{ [^\n]+ \} a16_knix_seccomp_Instruction_g\d+;",
):
    print(unique(td_pat))

l512_sym = unique(r"^typedef struct \{ [^\n]+ \} (l512_knix_seccomp_Instruction_g\d+);")
print(f"#define knix_seccomp_FilterBuf {l512_sym}")

FUNCS = [
    "knix_seccomp_statement",
    "knix_seccomp_branch",
    "knix_seccomp_linux_abi",
    "knix_seccomp_build",
]

parts = []
for name in FUNCS:
    m = re.findall(rf"^(static (?:K_INLINE )?[\w\* ]+ ({name}_g\d+)\([^\n]*\) \{{.*?^\}})", source, re.M | re.S)
    if len(m) != 1:
        raise ValueError(f"expected one definition for {name}, found {len(m)}")
    parts.append((name, m[0][1], m[0][0]))

all_body = "\n".join(p[2] for p in parts)
for kf in sorted(set(re.findall(r"\bk_file\d+\b", all_body))):
    print(f'static const char {kf}[] = "{kf}";')

for name, sym, full in parts:
    print(f"#define {name} {sym}")
    print(full)
