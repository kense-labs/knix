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
runs = re.findall(r"^static (?:K_NOINLINE )?k_i64 knix_run_run_with_standard_streams_g\d+(?:_\d+)?\([^\n]+\) \{.*?^\}", source, re.M | re.S)
if not runs:
    raise ValueError("missing knix_run_run_with_standard_streams_g definition")
lock_fn = one(source, r"^static (?:K_NOINLINE )?uint8_t knix_ro_mount_io_lock_workspace_g\d+\([^\n]+\) \{.*?^\}")
fd, flag, body, ret_var = one(lock_fn,
                              r"^ +([\w]+) = \(\*host_g\.root_fds_g\)\.e\[\w+\];\n"
                              r" +uint8_t (exclusive_g_\d+) = exclusive_g;\n"
                              r"( +\{\n +if \(exclusive_g_\d+\).*?^ +(\w+) = \(uint8_t\)\(\(k_i64\)\(\(k_i64\)\(\w+\)\) == \(k_i64\)\(0\)\);\n +goto L\d+;\n +\})")
statuses = set()
for r_text in runs:
    admit = one(r_text, r"^    if \([^\n]*rw_dir_g\.len[^\n]*goto L\d+;\n    if \([^\n]*rw_dirs_g\.len[^\n]*goto (L\d+);\n    L\d+:;")
    m_call = one(r_text, rf"^    uint8_t (\w+) = knix_ro_mount_io_lock_workspace_g\d+\([^\n]+, exclusive_workspace_g\);\n(?:    t\d+ = K_STACK\(k_sp \+ \d+\)->top;\n)*    if \(\1\) goto {admit};\n    \{{\n(.*?)^    \}}\n    {admit}:;")
    failure = m_call[1]
    msg = one(failure, r"^ +\w+\.data = \(\(uint8_t \*\)(k_str\d+)\); \w+\.len = 37;")
    one(source, rf'^static const uint8_t {msg}\[37\] = "workspace busy or locking unavailable";')
    res = one(failure, r"^ +return (\w+);$")
    st = one(failure, rf"^ +{res} = (\d+);$")
    if (len(re.findall(rf"\b{res}\b", failure)) != 2 or failure.count("return ") != 1
            or not failure.rstrip().endswith(f"return {res};")
            or set(re.findall(r"goto (\w+);", failure)) - set(re.findall(r"^ +(\w+):;", failure, re.M))):
        raise ValueError("unexpected rejection path")
    statuses.add(st)
if len(statuses) != 1:
    raise ValueError(f"divergent denial status across clones: {statuses}")
status = next(iter(statuses))
decls = [line for line in re.findall(r"^    k_[iu]\d+ \w+;", lock_fn, re.M)
         if re.search(r"\b" + line.split()[1][:-1] + r"\b", body)
         and line.split()[1][:-1] != fd]
done_label = one(body, r"goto (L\d+);")
model = "\n".join([*functions, f"static int acquire(k_i32 {fd}, uint8_t {flag}) {{",
                   f"    uint8_t {ret_var} = 0;", *decls, body, f"    {done_label}:;",
                   f"    return {ret_var} ? 0 : {status};", "}"])
(out / "lock.h").write_text(model)
bad = out / "negative"
bad.mkdir(exist_ok=True)
(bad / "lock.h").write_text(model.replace("operation_g = 2;", "operation_g = 1;"))
wrong_exit = out / "wrong_exit"
wrong_exit.mkdir(exist_ok=True)
(wrong_exit / "lock.h").write_text(model.replace(f"return {ret_var} ? 0 : {status};", f"return {ret_var} ? 0 : 125;"))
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
