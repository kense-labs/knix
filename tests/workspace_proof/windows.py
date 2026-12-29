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
lock_root = one(source, r"^static uint8_t knix_windows_workspace_lock_root_g\d+\([^\n]+\) \{.*?^\}")
stream_sym = one(source, r'^static const uint8_t (k_str\d+)\[20\] = ":knix-workspace-lock";')
busy_sym = one(source, r'^static const uint8_t (k_str\d+)\[37\] = "workspace busy or locking unavailable";')
helpers.append(f'static const uint8_t {stream_sym}[20] = ":knix-workspace-lock";')
helpers.append(f'static const uint8_t {busy_sym}[37] = "workspace busy or locking unavailable";')
helpers.append("#define K_MEMSET memset")

# Verify EVERY prepare_workspace clone calls lock_root(..., exclusive_workspace_g, -1) and returns busy_code (-1).
prepares = re.findall(r"^static k_i64 knix_windows_admission_prepare_workspace_g\d+(?:_\d+)?\([^\n]+\) \{.*?^\}", source, re.M | re.S)
if not prepares:
    raise ValueError("missing prepare_workspace definitions")
busy_code = None
for prep in prepares:
    bc = one(
        prep,
        r"knix_windows_workspace_lock_root_g\d+\([^\n]+, exclusive_workspace_g, -1\);\n"
        r"    if \(\(uint8_t\)\(!\w+\)\) \{\n"
        r"        \w+ = (-?\d+);\n"
        rf"        \w+\.data = \(\(uint8_t \*\){busy_sym}\); \w+\.len = 37;\n"
        r"        \w+ = \w+;\n"
        r"        \*k_r1 = \w+;\n"
        r"        return \w+;\n"
        r"    \}\n"
    )
    if busy_code is None:
        busy_code = bc
    elif bc != busy_code:
        raise ValueError("divergent busy_code across prepare_workspace clones")

# Verify admission run propagates prepare_workspace errors before worker creation.
admit_runs = re.findall(r"^static k_i64 knix_windows_admission_run_with_net_env_g\d+(?:_\d+)?\([^\n]+\) \{.*?^\}", source, re.M | re.S)
if not admit_runs:
    raise ValueError("missing admission run_with_net_env definitions")
for ar in admit_runs:
    one(ar, r"knix_windows_admission_prepare_workspace_g\d+(?:_\d+)?\([^;]+;\n(?:[^\n]+\n)*?"
            r" +ws_err_g = \w+;\n"
            r" +if \(\(uint8_t\)\(!\(\(k_i64\)\(\(k_i64\)\(ws_err_g\)\) == \(k_i64\)\(0\)\)\)\) \{.*?"
            r"return \w+;")

# Verify windows_user_mode.k::run maps WORKSPACE_BUSY (-1) directly to stderr + exit 126.
# K reloads the stack slots used by the caller after admission. Only allow
# those reloads, and require status_g to use the admission result itself.
_, caller = one(
    source,
    r"^    (?P<result>t\d+) = knix_windows_admission_run_with_net_g\d+\([^;]+;\n"
    r"(?:    (?!(?P=result) )t\d+ = K_STACK\(k_sp \+ \d+\)->top;\n)*"
    r"    status_g = (?P=result);\n"
    rf"    if \(\(uint8_t\)\(\(k_i64\)\(\(k_i64\)\(status_g\)\) == \(k_i64\)\({busy_code}\)\)\) \{{"
    r"(.*?)^    \}",
)
one(caller, r"k_os_write_stderr\(\w+\);")
exit_var = one(caller, r"^        return (\w+);$")
exit_code = one(caller, rf"^        {exit_var} = (\d+);$")

# Extract the body of lock_root (for primary workspace index_g == -1, root_info returns *workspace_g.root_g).
body = one(lock_root, r"^    t0 = knix_windows_workspace_root_info_g\d+\([^\n]+\);\n(.*?)^    K_UNREACHABLE")
body = "    k_i64 index_g = -1;\n    t0 = (*workspace_g.root_g);\n" + body
# Map boolean lock_root return (0 = fail, 1 = ok) to CLI exit_code (126) / 0, preserving exact branch logic.
body = re.sub(r"        uint8_t (t\d+);\n        \1 = 0;\n        return \1;", f"        return {exit_code};", body)
body = re.sub(r"    uint8_t (t\d+);\n    \1 = 1;\n    return \1;", "    return 0;", body)
# Drop the dead index_g >= 0 branch since primary workspace passes index_g = -1 (verified above).
body = re.sub(
    r"    if \(\(uint8_t\)\(\(k_i64\)\(\(k_i64\)\(index_g\)\) < \(k_i64\)\(0\)\)\) \{\n"
    r"        \(\*workspace_g\.lock_g\) = handle_g;\n"
    r"    \} else \{\n"
    r"        \(\*workspace_g\.root_locks_g\)\.e\[index_g\] = handle_g;\n"
    r"    \}",
    "    (*workspace_g.lock_g) = handle_g;",
    body,
)

# Collect declarations referenced by the extracted lock_root body.
decls = []
for line in re.findall(r"^    (?:k_[iu]\d+|r_[iu]\d+|r_a\d+_[iu]\d+|sl_u8|a\d+_u\d+|int64_t) \w+;", lock_root, re.M):
    var = line.split()[-1][:-1]
    if re.search(rf"\b{var}\b", body):
        decls.append(line)

# Rewrite dynamic loader thunks to deterministic CBMC stubs, keeping every argument intact.
dl_copy_words = one(body, r"&name_g;\n[^\n]+\n +\w+ = (k_dl\d+_memcpy_call)\(")
dl_copy_wide = one(body, r"&wide_g;\n[^\n]+\n +\w+ = (k_dl\d+_memcpy_call)\(")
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
    "    uint8_t exclusive_g = exclusive_workspace_g;",
    *decls,
    body_stubbed,
    "}",
])
(out / "windows_lock.h").write_text(model)

mutants = {
    "wrong_mode": (model.replace("mode_g = 3;", "mode_g = 1;"), "nonblocking lock mode: FAILURE"),
    "handle_leak": (re.sub(r"\w+ = mock_close_handle\(\w+\);", "(void)0;", model), "lock failure closes stream handle: FAILURE"),
    "wrong_exit": (model.replace(f"return {exit_code};", "return 125;"), "denial returns 126: FAILURE"),
    "win_proof": None,
}
# Verify ZERO multi-element scalar-ref Win32/NT DLL wrappers exist in generated Windows C
# (K 0.8.3 copies scalar T& >1B into a single-element stack temp, which overflows multi-element buffers).
ALLOWED_SCALAR_REF_DLLS = {
    "OpenProcessToken", "GetTokenInformation", "VirtualProtect", "GetThreadTimes",
    "memcpy", "QueryInterruptTimePrecise", "QueryUnbiasedInterruptTimePrecise",
    "NtQuerySystemInformation", "GetExitCodeThread", "WriteFile", "ReadFile",
    "GetFileSizeEx", "SetFilePointerEx", "CreateAppContainerProfile",
    "ConvertSidToStringSidW", "ConvertStringSecurityDescriptorToSecurityDescriptorW",
    "DuplicateHandle", "CreatePipe", "InitializeProcThreadAttributeList",
    "IsProcessInJob", "GetExitCodeProcess", "PeekNamedPipe", "SetFileTime",
    "NtCreateFile", "GetSystemTimePreciseAsFileTime", "NtSetInformationFile",
    "NtWriteFile", "NtReadFile", "NtQueryInformationFile",
    "GetNumberOfConsoleInputEvents", "ReadConsoleInputW", "GetConsoleMode",
    "ioctlsocket", "accept", "getsockname", "getpeername", "recvfrom", "getsockopt",
}
for sym, winname, params in re.findall(r"^static K_DL_CALL \S+ (k_dl\d+_(\w+)_call)\(([^)]*)\)", source, re.M):
    if re.search(r"\br_u16\b", params):
        raise ValueError(f"forbidden scalar r_u16 Win32 DLL wrapper (stack bounce bug): {winname} ({sym}): {params}")
    if re.search(r"\br_(?:u32|u64|i32|i64)\b", params) and winname not in ALLOWED_SCALAR_REF_DLLS:
        raise ValueError(f"unreviewed scalar-ref Win32 DLL wrapper: {winname} ({sym}): {params}")
del mutants["win_proof"]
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
