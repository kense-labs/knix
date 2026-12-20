"""Extract the inlined numeric option dispatcher and the optimized byte comparator."""
import re


def one(pattern, source):
    result, = set(re.findall(pattern, source, re.M | re.S))
    return result


def extract(source):
    struct = one(r"^struct (knix_limit_calls_SchedulingGrant_g\d+) \{.*?^\};", source)
    struct_def = one(rf"^struct {struct} \{{.*?^\}};", source)
    parse_sym = one(r"\b(knix_limit_calls_parse_bounded_u32_g\d+)\(", source)
    definitions = ["typedef uint32_t k_u32;", "typedef " + struct_def[:-1] + " Grant;",
                   f"typedef Grant *r_{struct};",
                   one(r"^typedef struct \{ [^\n]+ \} sl_u8;", source)]
    if parse_sym != "knix_limit_calls_parse_bounded_u32_g16":
        definitions.append(f"#define {parse_sym} knix_limit_calls_parse_bounded_u32_g16")
    for bits in (32, 64):
        definitions.append(one(rf"^static uint{bits}_t k_ld{bits}\([^\n]+", source))
    for name in ("k_memeq_long", "k_memeq"):
        definitions.append(one(rf"^static (?:K_NOINLINE )?int {name}\([^\n]+\{{.*?^\}}", source)
                           .replace("K_NOINLINE ", ""))
    fns = re.findall(
        r"^static (?:K_NOINLINE )?uint8_t (knix_limit_calls_grant_option_g\d+(?:_\d+)?)\([^\n]+\) \{\n(.*?)^\}",
        source, re.M | re.S,
    )
    if fns:
        norm0 = None
        chosen_body = None
        for _, body in fns:
            body_clean = re.sub(r"^ +K_UNREACHABLE\([^\n]+\);\n", "", body, flags=re.M)
            norm = re.sub(r"\bk_str\d+\b", "k_strN", body_clean)
            norm = re.sub(r"\bknix_limit_calls_parse_bounded_u32_g\d+\b", "parse_u32", norm)
            if norm0 is None:
                norm0 = norm
                chosen_body = body_clean
            elif norm != norm0:
                raise ValueError("divergent grant_option clones")
        names = sorted(set(re.findall(r"\bk_str\d+\b", chosen_body)))
        if len(names) != 7 or chosen_body.count(f"{parse_sym}(") != 7:
            raise ValueError("expected seven distinct option branches")
        for name in names:
            definitions.append(one(rf'^static const uint8_t {name}\[\d+\] = "--[a-z-]+";', source))
        definitions.append("static int dispatch(Grant *grant_g, sl_u8 option_in, sl_u8 text_in) {")
        definitions.append("    void *option_g_data = option_in.data; int64_t option_g_len = option_in.len;")
        definitions.append("    void *text_g_data = text_in.data; int64_t text_g_len = text_in.len;")
        definitions.append(chosen_body)
        definitions.append("}")
        return "\n".join(definitions) + "\n"
    token, block, success, failure = one(
        r"^ +grant_g = &scheduling_g;\n +option_g = [^\n]+\n +t\d+ = [^\n]+\n"
        r" +(text_g_\d+) = [^\n]+\n +\{\n(.*?)^ +\}\n +(L\d+):;\n +\{\n"
        r" +\w+ = k_add_i64\(\w+, 2, [^\n]+\n +\}\n +goto L\d+;\n +(L\d+):;", source)
    block = "\n".join(line.strip() for line in block.splitlines())
    names = sorted(set(re.findall(r"\bk_str\d+\b", block)))
    if len(names) != 7 or block.count(f"{parse_sym}(") != 7:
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
