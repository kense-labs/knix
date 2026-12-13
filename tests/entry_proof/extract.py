"""Keep the optimized ELF planner's final decision, after the segment loop."""
from pathlib import Path
import re
import sys

source = Path(sys.argv[1]).read_text()
target = sys.argv[2]


def one(text, pattern):
    matches = re.findall(pattern, text, re.M | re.S)
    if len(matches) != 1:
        raise ValueError(f"expected one {pattern}, found {len(matches)}")
    return matches[0]


planner = one(source, r"^static k_i64 knix_elf_plan_reader_g\d+(?:_\d+)?\([^\n]+\) \{.*?^\}")
tail = one(planner, r"(^    if \([^\n]*candidate_g\.segments_g\.len[^\n]*\n    if \(entryless_object_g\).*?)^    \(\*link_g\) = links_g;")
# Keep the failure return and successful plan assignment verbatim. Only the
# unrelated link output and unreachable epilogue following that store are omitted.
one(planner, r"^    \(\*link_g\) = links_g;\n    (t\d+) = 0;\n    return \1;\n    K_UNREACHABLE")
if target == "windows":
    print(one(source, r"^static uint8_t knix_execution_contains_entry_g\d+\([^\n]*\) \{.*?^\}"))
    one(tail, r"knix_execution_contains_entry_g\d+\(&candidate_g\)")
elif target == "linux":
    one(tail, r"plan_g_2 = &candidate_g;")
else:
    raise ValueError(target)
print("static k_i64 decide(LoadPlan candidate_g, uint8_t entryless_object_g, LoadPlan *plan_g) {")
for typename, name in re.findall(r"^    (\w+) (\w+);$", planner, re.M):
    if name != "candidate_g" and re.search(rf"\b{name}\b", tail):
        print(f"    {typename} {name};")
print(tail)
print("    return 0;\n}")
