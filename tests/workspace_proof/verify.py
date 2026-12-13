"""Verify the inlined Linux workspace lock call in generated release C."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

out = Path("build/workspace-proof")
out.mkdir(parents=True, exist_ok=True)
source = Path(sys.argv[1]).read_text()
harness = Path(__file__).with_name("lock.c")


def one(text, pattern):
    rows = re.findall(pattern, text, re.M | re.S)
    if len(rows) != 1:
        raise ValueError(f"missing or ambiguous match for {pattern}")
    return rows[0]


functions = [one(source, rf"^static \w+ knix_linux_kernel_{f}_g\d+\([^\n]+\) \{{.*?^\}}")
             for f in ("number", "invoke")]
run = one(source, r"^static (?:K_NOINLINE )?k_i64 knix_run_run_with_standard_streams_g\d+\([^\n]+\) \{.*?^\}")
admit = one(run, r"^    if \([^\n]*rw_dir_g\.len[^\n]*goto (L\d+);\n    uint8_t exclusive_g = exclusive_workspace_g;")
fd, flag, body, denied = one(run, r"^ +([\w]+) = k_component_ro_mounts_g_\d+\.e\[\w+\];\n"
                            r" +uint8_t (exclusive_g_\d+) = exclusive_g;\n"
                            r"( +\{\n +if \(exclusive_g_\d+\).*?^ +L\d+:;\n +goto (L\d+);)")
if admit == denied or f"goto {admit};" not in body:
    raise ValueError("unexpected control flow")
# Slice out logging and resource cleanup, preserving the actual result.
failure = one(run, rf"^    {denied}:;\n    \{{\n(.*?)^    \}}\n    {admit}:;")
message = one(failure, r"^ +\w+\.data = \(\(uint8_t \*\)(k_str\d+)\); \w+\.len = 37;")
one(source, rf'^static const uint8_t {message}\[37\] = "workspace busy or locking unavailable";')
result = one(failure, r"^ +return (\w+);$")
status = one(failure, rf"^ +{result} = (\d+);$")
if (len(re.findall(rf"\b{result}\b", failure)) != 2 or failure.count("return ") != 1
        or not failure.rstrip().endswith(f"return {result};")
        or set(re.findall(r"goto (\w+);", failure)) - set(re.findall(r"^ +(\w+):;", failure, re.M))):
    raise ValueError("unexpected rejection path")
decls = [line for line in re.findall(r"^    k_[iu]\d+ \w+;", run, re.M)
         if re.search(r"\b" + line.split()[1][:-1] + r"\b", body)
         and line.split()[1][:-1] != fd]
model = "\n".join([*functions, f"static int acquire(k_i32 {fd}, uint8_t {flag}) {{",
                   *decls, body, f"{denied}: return {status};", f"{admit}: return 0;", "}"])
(out / "lock.h").write_text(model)
bad = out / "negative"
bad.mkdir(exist_ok=True)
(bad / "lock.h").write_text(model.replace("operation_g = 2;", "operation_g = 1;"))
wrong_exit = out / "wrong_exit"
wrong_exit.mkdir(exist_ok=True)
(wrong_exit / "lock.h").write_text(model.replace(f"{denied}: return {status};", f"{denied}: return 125;"))
for name, flags, code, marker in (
        ("proof", ["--unsigned-overflow-check"], 0, "VERIFICATION SUCCESSFUL"),
        ("coverage", ["-DWITNESSES", "--cover", "cover"], 0, "** 4 of 4 covered (100.0%)"),
        ("negative", [], 10, "nonblocking lock mode: FAILURE"),
        ("wrong_exit", [], 10, "denial returns 126: FAILURE")):
    command = [os.environ.get("CBMC", "cbmc"), str(harness), "-I", str(out / name if code == 10 else out),
               "--function", "check_lock", "--drop-unused-functions", *flags]
    proc = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    (out / (name + ".log")).write_text(proc.stdout)
    if proc.returncode != code or marker not in proc.stdout:
        raise RuntimeError(proc.stdout[-1400:])
    if name == "proof":
        count = int(one(proc.stdout, r"^\*\* 0 of (\d+) failed "))
        version = proc.stdout.splitlines()[0]
    print(marker)
files = [Path(__file__), harness, out / "lock.h"]
report = dict(tool=version, checked=count, reachable=4, wrong_mode="counterexample", wrong_exit="counterexample",
              sha256={p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in files})
(out / "report.json").write_text(json.dumps(report, indent=2) + "\n")
