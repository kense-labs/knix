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
sys.path.insert(0, str(here.parent))
import mount_matrix

limit = mount_matrix.capacity()
subprocess.run([sys.executable, here / "verify.py", sys.argv[1]], check=True)
out = Path("build/workspace-proof")
source = Path(sys.argv[1]).read_text()
model = (out / "lock.h").read_text()
error = one(model, r"return \w+ \? 0 : (\d+);")
runs = re.findall(r"^static (?:K_NOINLINE )?k_i64 knix_run_run_with_standard_streams_g\d+(?:_\d+)?\([^\n]+\) \{.*?^\}", source, re.M | re.S)
if not runs:
    raise ValueError("missing knix_run_run_with_standard_streams_g definition")
for r_clone in runs:
    ad_c = one(r_clone, r"^    if \([^\n]*rw_dir_g\.len[^\n]*goto L\d+;\n    if \([^\n]*rw_dirs_g\.len[^\n]*goto (L\d+);\n    L\d+:;")
    one(r_clone, rf"^    uint8_t (\w+) = knix_ro_mount_io_lock_workspace_g\d+\([^\n]+, exclusive_workspace_g\);\n(?:    t\d+ = K_STACK\(k_sp \+ \d+\)->top;\n)*    if \(\1\) goto {ad_c};")
lock_fn = one(source, r"^static (?:K_NOINLINE )?uint8_t knix_ro_mount_io_lock_workspace_g\d+\([^\n]+\) \{.*?^\}")
loop_body = one(lock_fn, r"(^    t0 = \(\(int64_t\)\(\*host_g\.mounts_g\)\.records_g\.len\);.*?^    return t8;)")
query, args, idx = one(loop_body, r"(knix_ro_mount_io_is_read_only_g\d+)\((host_g\.mounts_g, [^\n]+, (\w+))\);")
loop_body = loop_body.replace(f"{query}({args})", f"read_only(host_g.mounts_g, {idx})")
predicate = one(source, rf"^static (?:K_NOINLINE )?uint8_t {query}\([^\n]+, k_i64 mount_idx_g\) \{{\n"
                        r" +knix_ro_mount_io_HostMounts_g\d+ host_g; host_g\.mounts_g = host_g_mounts_g;[^\n]+\n(.*?)^\}")
decls = [d for d in re.findall(r"^    k_[iu]\d+ \w+;", lock_fn, re.M)
         if re.search(r"\b" + d.split()[1][:-1] + r"\b", loop_body)]
header = "\n".join(["static uint8_t read_only(Mounts *m, k_i64 mount_idx_g) {",
                    "    Host host_g = {m};", predicate, "}",
                    "typedef struct { Mounts *mounts_g; Roots *root_fds_g; } LockHost;",
                    "static uint8_t run_lock_workspace(Mounts *m, Roots *r, uint8_t exclusive_g) {",
                    "    LockHost host_g = {m, r};", *decls, loop_body, "}",
                    "static int select_mount(Mounts *k_component_ro_mounts_g_0, Roots k_component_ro_mounts_g_1,",
                    "                        Path rw_dir_g, Path rw_dirs_g, uint8_t exclusive_workspace_g) {",
                    "    if (rw_dir_g.len == 0 && rw_dirs_g.len == 0) return 0;",
                    f"    return run_lock_workspace(k_component_ro_mounts_g_0, &k_component_ro_mounts_g_1, exclusive_workspace_g) ? 0 : {error};",
                    "}"])
(out / "selection.h").write_text(header)
bad = out / "wrong_root"
bad.mkdir(exist_ok=True)
mutant, count = re.subn(r"\(\*host_g\.root_fds_g\)\.e\[\w+\]", "(*host_g.root_fds_g).e[0]", header)
if count != 1 or mutant == header:
    raise ValueError("missing root selection")
(bad / "selection.h").write_text(mutant)
for name, flags, rc, expected in (
        ("scan", [], 0, "VERIFICATION SUCCESSFUL"),
        ("scan_cover", ["-DWITNESSES", "--cover", "cover"], 0, "** 5 of 5 covered (100.0%)"),
        ("wrong_root", [], 10, "first writable root descriptor: FAILURE")):
    cmd = [os.environ.get("CBMC", "cbmc"), str(here / "selection.c"), "-I", str(bad if rc else out),
           "-I", str(out), "--function", "check_selection", f"-DMOUNT_LIMIT={limit}",
           "--unwind", str(limit + 1), "--drop-unused-functions",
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
         out / "selection.h", out / "lock.h", Path(mount_matrix.__file__)]
report = dict(tool=tool, mount_limit=limit, checks=checks, reachable=5, wrong_root="counterexample",
              sha256={("controller.c" if i == 0 else p.name): hashlib.sha256(p.read_bytes()).hexdigest()
                      for i, p in enumerate(files)})
(out / "selection.json").write_text(json.dumps(report, indent=2) + "\n")
