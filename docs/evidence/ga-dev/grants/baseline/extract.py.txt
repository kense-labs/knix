"""Extract the inlined numeric option dispatcher and the optimized byte comparator."""
import re


def one(pattern, source):
    result, = set(re.findall(pattern, source, re.M | re.S))
    return result


def extract(source):
    struct = one(r"^struct knix_limit_calls_SchedulingGrant_g16 \{.*?^\};", source)
    definitions = ["typedef uint32_t k_u32;", "typedef " + struct[:-1] + " Grant;",
                   one(r"^typedef struct \{ [^\n]+ \} sl_u8;", source)]
    for bits in (32, 64):
        definitions.append(one(rf"^static uint{bits}_t k_ld{bits}\([^\n]+", source))
    for name in ("k_memeq_long", "k_memeq"):
        definitions.append(one(rf"^static (?:K_NOINLINE )?int {name}\([^\n]+\{{.*?^\}}", source)
                           .replace("K_NOINLINE ", ""))
    token, block, success, failure = one(
        r"^ +grant_g = &scheduling_g;\n +option_g = [^\n]+\n +t\d+ = [^\n]+\n"
        r" +(text_g_\d+) = [^\n]+\n +\{\n(.*?)^ +\}\n +(L\d+):;\n +\{\n"
        r" +\w+ = k_add_i64\(\w+, 2, [^\n]+\n +\}\n +goto L\d+;\n +(L\d+):;", source)
    block = "\n".join(line.strip() for line in block.splitlines())
    names = sorted(set(re.findall(r"\bk_str\d+\b", block)))
    if len(names) != 7 or block.count("knix_limit_calls_parse_bounded_u32_g16(") != 7:
        raise ValueError("expected seven distinct option branches")
    for name in names:
        definitions.append(one(rf'^static const uint8_t {name}\[\d+\] = "--[a-z-]+";', source))
    definitions.append(f"static int dispatch(Grant *grant_g, sl_u8 option_g, sl_u8 {token}) {{")
    for symbol in sorted(set(re.findall(r"^(t\d+|value_g(?:_\d+)?)(?:\.data)? = ", block, re.M))):
        if re.search(rf"^uint8_t {symbol} =", block, re.M):
            continue
        kind = "sl_u8" if f"{symbol} = option_g;" in block or f"{symbol}.data =" in block else "k_u32"
        if not re.search(rf"^ +{kind} {symbol};$", source, re.M):
            raise ValueError("missing declaration " + symbol)
        definitions.append(f"{kind} {symbol};")
    definitions.extend([block, f"{success}: return 1;", f"{failure}: return 0;", "}"])
    return "\n".join(definitions) + "\n"
