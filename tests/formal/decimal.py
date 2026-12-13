"""Extract the release-mode CLI decimal parser and its narrowing macros."""
from pathlib import Path
import re
import sys

source = Path(sys.argv[1]).read_text()


def one(pattern):
    definitions = set(re.findall(pattern, source, re.M | re.S))
    if len(definitions) != 1:
        raise ValueError(f"missing or inconsistent definition for {pattern}")
    return definitions.pop()


print("""
typedef unsigned char uint8_t;
typedef unsigned int uint32_t, k_u32;
typedef unsigned long long uint64_t;
typedef long long int64_t, k_i64;
#define K_UNREACHABLE(...) __CPROVER_assert(0, "unreachable")
""")
print(one(r"^typedef struct \{ [^\n]+ \} sl_u8;"))
for op in ("k_add_u32", "k_mul_u32", "k_sub_u8"):
    print(one(rf"^#define {op}\([^\n]+"))
body = one(r"^static k_u32 knix_limit_calls_parse_bounded_u32_g\d+\([^\n]*\) \{.*?^\}")
print("#define parse", body.split("(")[0].split()[-1])
print(body)
