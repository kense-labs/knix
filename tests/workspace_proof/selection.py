"""Extend the generated lock proof to the enclosing Linux mount scan."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys


def one(text, pattern):
    result, = re.findall(pattern, text, re.M | re.S)
    return result


here = Path(__file__).resolve().parent
subprocess.run([sys.executable, here / "verify.py", sys.argv[1]], check=True)
out = Path("build/workspace-proof")
source = Path(sys.argv[1]).read_text()
model = (out / "lock.h").read_text()
deny, error, admit = one(model, r"^(L\d+): return (\d+);\n(L\d+): return 0;")
run = one(source, r"^static (?:K_NOINLINE )?k_i64 knix_run_run_with_standard_streams_g\d+\([^\n]+\) \{.*?^\}")
one(run, r"^    ro_mounts_g.mounts_g = &\(\*k_component_ro_mounts_g_0\);")
one(run, r"^    ro_mounts_g.root_fds_g = &k_component_ro_mounts_g_1;")
one(run, r"^    a16_i32 k_component_ro_mounts_g_1;")
body = one(run, rf"(^    if \([^\n]*rw_dir_g\.len[^\n]*goto {admit};\n    uint8_t exclusive_g = .*?)^    {deny}:;")
# Drop compiler stack bookkeeping and project the read-only query onto
# its only live fields. Keep the actual loop, subscripts and branches.
body = re.sub(r"^ +(?:K_STACK\(k_sp \+ \d+\)->top = t\d+|t\d+ = K_STACK\(k_sp \+ \d+\)->top);\n", "", body, flags=re.M)
query, args, idx = one(body, r"(knix_ro_mount_io_is_read_only_g\d+)\((ro_mounts_g.mounts_g, [^\n]+, (\w+), k_sp \+ \d+)\);")
body = body.replace(f"{query}({args})", f"read_only(k_component_ro_mounts_g_0, {idx})")
predicate = one(source, rf"^static uint8_t {query}\([^\n]+, k_i64 mount_idx_g, int64_t k_sp\) \{{\n"
                        r" +knix_ro_mount_io_HostMounts_g\d+ host_g; host_g.mounts_g = host_g_mounts_g;[^\n]+\n(.*?)^\}")
decls = [d for d in re.findall(r"^    k_[iu]\d+ \w+;", run, re.M)
         if re.search(r"\b" + d.split()[1][:-1] + r"\b", body)]
header = "\n".join(["static uint8_t read_only(Mounts *m, k_i64 mount_idx_g) {",
                    "    Host host_g = {m};", predicate, "}",
                    "static int select_mount(Mounts *k_component_ro_mounts_g_0, Roots k_component_ro_mounts_g_1,",
                    "                        Path rw_dir_g, uint8_t exclusive_workspace_g) {",
                    *decls, body, f"{deny}: return {error};", f"{admit}: return 0;", "}"])
(out / "selection.h").write_text(header)
bad = out / "wrong_root"
bad.mkdir(exist_ok=True)
mutant, count = re.subn(r"k_component_ro_mounts_g_1.e\[\w+\]", "k_component_ro_mounts_g_1.e[0]", header)
if count != 1 or mutant == header:
    raise ValueError("missing root selection")
(bad / "selection.h").write_text(mutant)
for name, flags, rc, expected in (
        ("scan", [], 0, "VERIFICATION SUCCESSFUL"),
        ("scan_cover", ["-DWITNESSES", "--cover", "cover"], 0, "** 5 of 5 covered (100.0%)"),
        ("wrong_root", [], 10, "first writable root descriptor: FAILURE")):
    cmd = [os.environ.get("CBMC", "cbmc"), str(here / "selection.c"), "-I", str(bad if rc else out),
           "-I", str(out), "--function", "check_selection", "--unwind", "17", "--drop-unused-functions",
           *(flags or ["--unwinding-assertions", "--unsigned-overflow-check", "--slice-formula"])]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    (out / (name + ".log")).write_text(proc.stdout)
    if proc.returncode != rc or expected not in proc.stdout:
        raise RuntimeError(proc.stdout[-1500:])
    if name == "scan":
        checks = int(one(proc.stdout, r"^\*\* 0 of (\d+) failed "))
        tool = proc.stdout.splitlines()[0]
    print(expected)
files = [Path(sys.argv[1]), here / "selection.py", here / "selection.c", here / "lock.c",
         out / "selection.h", out / "lock.h"]
report = dict(tool=tool, checks=checks, reachable=5, wrong_root="counterexample",
              sha256={("controller.c" if i == 0 else p.name): hashlib.sha256(p.read_bytes()).hexdigest()
                      for i, p in enumerate(files)})
(out / "selection.json").write_text(json.dumps(report, indent=2) + "\n")
