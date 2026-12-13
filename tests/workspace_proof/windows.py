"""Verify the inlined Windows NTFS ADS workspace lock in generated release C."""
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
harness = Path(__file__).with_name("windows_lock.c")


def one(text, pattern):
    rows = re.findall(pattern, text, re.M | re.S)
    if len(rows) != 1:
        raise ValueError(f"missing or ambiguous match for {pattern}")
    return rows[0]


helpers = [
    one(source, r"^static uint64_t k_mul_u64\([^\n]+"),
    one(source, r"^static uint64_t k_shl_u64\([^\n]+"),
    one(source, r"^static uint64_t k_add_u64\([^\n]+"),
]
prepare = one(source, r"^static k_i64 knix_windows_admission_prepare_workspace_g\d+\([^\n]+\) \{.*?^\}")
stream_sym = one(source, r'^static const uint8_t (k_str\d+)\[20\] = ":knix-workspace-lock";')
busy_sym = one(source, r'^static const uint8_t (k_str\d+)\[37\] = "workspace busy or locking unavailable";')
helpers.append(f'static const uint8_t {stream_sym}[20] = ":knix-workspace-lock";')
helpers.append(f'static const uint8_t {busy_sym}[37] = "workspace busy or locking unavailable";')

# Extract the exact inlined lock_root block and its L_deny / L_admit epilogue from prepare_workspace.
body, deny, busy_code, admit = one(
    prepare,
    rf"(^    uint8_t exclusive_g = exclusive_workspace_g;\n    \{{.*?^    \}}\n)"
    rf"    (L\d+):;\n    \{{\n"
    rf"        \w+ = (-?\d+);\n"
    rf"        \w+\.data = \(\(uint8_t \*\){busy_sym}\); \w+\.len = 37;\n"
    rf"        \w+ = \w+;\n"
    rf"        \*k_r1 = \w+;\n"
    rf"        return \w+;\n"
    rf"    \}}\n"
    rf"    (L\d+):;\n"
    rf"    \w+ = 0;"
)
if deny == admit or f"goto {deny};" not in body or f"goto {admit};" not in body:
    raise ValueError("unexpected Windows lock control flow")

# Verify admission::run propagates prepare_workspace errors before worker creation.
admit_run = one(source, r"^static k_i64 knix_windows_admission_run_g\d+\([^\n]+\) \{.*?^\}")
one(admit_run, r"knix_windows_admission_prepare_workspace_g\d+\([^;]+;\n(?:[^\n]+\n)*?"
               r" +ws_err_g = \w+;\n"
               r" +if \(\(uint8_t\)\(!\(\(k_i64\)\(\(k_i64\)\(ws_err_g\)\) == \(k_i64\)\(0\)\)\)\) \{.*?"
               r"return \w+;")

# Verify windows_user_mode.k::run maps WORKSPACE_BUSY (-1) directly to stderr + exit 126.
caller = one(source, r"knix_windows_admission_run_g\d+\([^;]+;\n    status_g = \w+;\n"
                     rf"    if \(\(uint8_t\)\(\(k_i64\)\(\(k_i64\)\(status_g\)\) == \(k_i64\)\({busy_code}\)\)\) \{{"
                     r"(.*?)^    \}")
one(caller, r"k_os_write_stderr\(\w+\);")
exit_var = one(caller, r"^        return (\w+);$")
exit_code = one(caller, rf"^        {exit_var} = (\d+);$")
tail = caller.split(f"return {exit_var};", 1)[1].strip()
if (len(re.findall(rf"\b{exit_var}\b", caller)) != 2 or caller.count("return ") != 1
        or (tail and not re.fullmatch(r"(?:K_STACK\([^\n]+\)->top = \w+;\s*)+", tail))):
    raise ValueError("unexpected Windows busy rejection path")

# Collect declarations referenced by the extracted lock_root body.
decls = []
for line in re.findall(r"^    (?:k_[iu]\d+|r_[iu]\d+|sl_u8|a\d+_u\d+|int64_t) \w+;", prepare, re.M):
    var = line.split()[-1][:-1]
    if re.search(rf"\b{var}\b", body):
        decls.append(line)

# Rewrite dynamic loader thunks to deterministic CBMC stubs, keeping every argument intact.
dl_copy_words = one(body, r"&name_g\.e\[0\];\n[^\n]+\n +\w+ = (k_dl\d+_memcpy_call)\(")
dl_copy_wide = one(body, r"&wide_g_\d+\.e\[0\];\n[^\n]+\n +\w+ = (k_dl\d+_memcpy_call)\(")
dl_nt_create = one(body, r"(k_dl\d+_NtCreateFile_call)\(")
dl_lock_file = one(body, r"(k_dl\d+_LockFileEx_call)\(")
dl_close = one(body, r"(k_dl\d+_CloseHandle_call)\(")
body_stubbed = (
    body.replace(dl_copy_words, "copy_words")
        .replace(dl_copy_wide, "copy_wide")
        .replace(dl_nt_create, "mock_nt_create")
        .replace(dl_lock_file, "mock_lock_file")
        .replace(dl_close, "mock_close_handle")
)

model = "\n".join([
    *helpers,
    "static int acquire_windows(WorkspaceModel workspace_g, uint8_t exclusive_workspace_g) {",
    *decls,
    body_stubbed,
    f"{deny}: return {exit_code};",
    f"{admit}: return 0;",
    "}",
])
(out / "windows_lock.h").write_text(model)

mutants = {
    "wrong_mode": (model.replace("mode_g = 3;", "mode_g = 1;"), "nonblocking lock mode: FAILURE"),
    "handle_leak": (re.sub(r"\w+ = mock_close_handle\(\w+\);", "(void)0;", model), "lock failure closes stream handle: FAILURE"),
    "wrong_exit": (model.replace(f"{deny}: return {exit_code};", f"{deny}: return 125;"), "denial returns 126: FAILURE"),
}
for name, (mutated, _) in mutants.items():
    if mutated == model:
        raise ValueError(f"mutant {name} did not change model")
    d = out / ("win_" + name)
    d.mkdir(exist_ok=True)
    (d / "windows_lock.h").write_text(mutated)

cases = [
    ("win_proof", ["--unsigned-overflow-check", "--unwind", "21", "--unwinding-assertions"], 0, "VERIFICATION SUCCESSFUL", out),
    ("win_coverage", ["-DWITNESSES", "--cover", "cover", "--unwind", "21"], 0, "** 6 of 6 covered (100.0%)", out),
]
for name, (_, marker) in mutants.items():
    cases.append(("win_" + name, ["--unwind", "21"], 10, marker, out / ("win_" + name)))

for name, flags, code, marker, inc in cases:
    command = [os.environ.get("CBMC", "cbmc"), str(harness), "-I", str(inc),
               "--function", "check_windows_lock", "--drop-unused-functions", *flags]
    proc = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    (out / (name + ".log")).write_text(proc.stdout)
    if proc.returncode != code or marker not in proc.stdout:
        raise RuntimeError(proc.stdout[-1500:])
    if name == "win_proof":
        count = int(one(proc.stdout, r"^\*\* 0 of (\d+) failed "))
        version = proc.stdout.splitlines()[0]
    print(name, marker)

files = [Path(__file__), harness, out / "windows_lock.h"]
report = dict(
    tool=version,
    checked=count,
    reachable=6,
    mutants={name: "counterexample" for name in mutants},
    sha256={p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in files},
)
(out / "windows_report.json").write_text(json.dumps(report, indent=2) + "\n")
