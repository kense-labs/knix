"""Exercise Windows cooperating --rw and --rw-exclusive workspace locks on NTFS."""
import argparse
from contextlib import contextmanager
import ctypes
from ctypes import wintypes
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

BUSY = b"knix: workspace busy or locking unavailable\n"


@contextmanager
def external_lock(workspace, exclusive):
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    k32.CreateFileW.restype = wintypes.HANDLE
    k32.LockFileEx.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
                               wintypes.DWORD, ctypes.c_void_p]
    k32.LockFileEx.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = k32.CreateFileW(str(workspace) + ":knix-workspace-lock", 0x80000000, 7, None, 4, 0, None)
    if handle == wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        ov = (wintypes.DWORD * 8)()
        if not k32.LockFileEx(handle, 3 if exclusive else 1, 0, 1, 0, ov):
            raise ctypes.WinError(ctypes.get_last_error())
        yield
    finally:
        k32.CloseHandle(handle)


def wait_file(path, timeout=15.0):
    deadline = time.monotonic() + timeout
    while not path.exists():
        if time.monotonic() > deadline:
            raise TimeoutError(f"timed out waiting for {path}")
        time.sleep(0.02)


def run_sample(knix, sample, token, work, flag, extra=(), expected_error=b""):
    argv = [knix, "run", *extra, "--ro", "/input", token, flag, work, "--", sample]
    proc = subprocess.run(argv, capture_output=True, timeout=20)
    expected = 126 if expected_error else 0
    stdout = b"" if expected_error else b"hello from knix\n"
    if (proc.returncode, proc.stdout, proc.stderr) != (expected, stdout, expected_error):
        raise AssertionError((flag, extra, proc.returncode, proc.stdout, proc.stderr))
    out = Path(work) / "result"
    if not expected_error:
        if out.read_bytes() != b"knix":
            raise AssertionError("wrong workspace writeback")
        out.unlink()
    if list(Path(work).iterdir()):
        raise AssertionError(("unexpected files in workspace", list(Path(work).iterdir())))
    return proc.returncode


def hold_live(knix, concurrent, work, flag, token_file):
    cmd = [knix, "run", "--timeout", "30000", "--ro", "/input", token_file, flag, work, "--cwd", "/work", "--", concurrent]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        wait_file(Path(work) / "ready")
    except Exception:
        proc.kill()
        out, err = proc.communicate(timeout=10)
        raise RuntimeError(f"holder failed to reach ready: rc={proc.returncode} out={out!r} err={err!r}")
    return proc


def finish_live(proc, work, token_bytes, expect_rc=42):
    (Path(work) / "go").write_bytes(b"1")
    out, err = proc.communicate(timeout=20)
    if proc.returncode != expect_rc or err or out != token_bytes:
        raise AssertionError((proc.returncode, out, err))
    if (Path(work) / "result").read_bytes() != token_bytes:
        raise AssertionError("concurrent result mismatch")
    for name in ("ready", "go", "result"):
        p = Path(work) / name
        if p.exists():
            p.unlink()


def exercise(root, knix, sample, concurrent):
    results = {}
    real_parent = root / "real_parent"
    work = real_parent / "work"
    work.mkdir(parents=True)
    ro_dir = root / "ro_dir"
    ro_dir.mkdir()
    token = root / "input"
    token.write_bytes(b"knix")
    ctoken = root / "ctoken"
    cbytes = bytes(range(32))
    ctoken.write_bytes(cbytes)

    # 1. External lock matrix (also verifies --ro-dir locked externally does not interfere).
    with external_lock(ro_dir, True):
        ro_args = ("--ro-dir", "/ro0", ro_dir)
        with external_lock(work, True):
            results["ext_ex_deny_rw"] = run_sample(knix, sample, token, work, "--rw", ro_args, BUSY)
            results["ext_ex_deny_ex"] = run_sample(knix, sample, token, work, "--rw-exclusive", ro_args, BUSY)
        with external_lock(work, False):
            results["ext_sh_allow_rw"] = run_sample(knix, sample, token, work, "--rw", ro_args)
            results["ext_sh_deny_ex"] = run_sample(knix, sample, token, work, "--rw-exclusive", ro_args, BUSY)
        results["unlocked_ex"] = run_sample(knix, sample, token, work, "--rw-exclusive", ro_args)

    # 2. Both --rw and --rw-exclusive on CLI rejected with usage error (2).
    dual = subprocess.run([knix, "run", "--rw", work, "--rw-exclusive", work, "--", sample],
                          capture_output=True, timeout=15)
    assert dual.returncode == 2 and b"Usage:" in dual.stderr
    results["dual_flag_usage"] = dual.returncode

    # 3. Live dual-controller contention across all 4 pairs.
    for first, second, conflict in (
            ("--rw", "--rw", False),
            ("--rw", "--rw-exclusive", True),
            ("--rw-exclusive", "--rw", True),
            ("--rw-exclusive", "--rw-exclusive", True)):
        holder = hold_live(knix, concurrent, work, first, ctoken)
        try:
            probe = subprocess.run([knix, "run", "--ro", "/input", token, second, work, "--", sample],
                                   capture_output=True, timeout=20)
            if conflict:
                assert (probe.returncode, probe.stdout, probe.stderr) == (126, b"", BUSY), (
                    first, second, probe.returncode, probe.stdout, probe.stderr)
            else:
                assert (probe.returncode, probe.stdout, probe.stderr) == (0, b"hello from knix\n", b""), (
                    first, second, probe.returncode, probe.stdout, probe.stderr)
                assert (work / "result").read_bytes() == b"knix"
                (work / "result").unlink()
            results[f"live_{first.lstrip('-')}_vs_{second.lstrip('-')}"] = probe.returncode
        finally:
            finish_live(holder, work, cbytes)

    # 4. Ancestor NTFS junction + trailing backslash + uppercase path alias contention.
    alias_parent = root / "alias_parent"
    subprocess.run(["cmd", "/c", "mklink", "/J", str(alias_parent), str(real_parent)],
                   check=True, capture_output=True)
    try:
        alias_work = str(alias_parent / "WORK") + "\\"
        holder = hold_live(knix, concurrent, work, "--rw-exclusive", ctoken)
        try:
            for second in ("--rw", "--rw-exclusive"):
                probe = subprocess.run([knix, "run", "--ro", "/input", token, second, alias_work, "--", sample],
                                       capture_output=True, timeout=20)
                assert (probe.returncode, probe.stdout, probe.stderr) == (126, b"", BUSY), (
                    "alias", second, probe.returncode, probe.stderr)
                results[f"alias_{second.lstrip('-')}"] = probe.returncode
        finally:
            finish_live(holder, work, cbytes)
    finally:
        subprocess.run(["cmd", "/c", "rmdir", str(alias_parent)], check=True, capture_output=True)

    # 5. Abrupt controller termination (TerminateProcess) releases the kernel lock immediately.
    holder = hold_live(knix, concurrent, work, "--rw-exclusive", ctoken)
    with_conflict = subprocess.run([knix, "run", "--ro", "/input", token, "--rw-exclusive", work, "--", sample],
                                   capture_output=True, timeout=20)
    assert (with_conflict.returncode, with_conflict.stderr) == (126, BUSY)
    holder.kill()
    holder.wait(timeout=10)
    (work / "ready").unlink()
    results["post_crash_exclusive"] = run_sample(knix, sample, token, work, "--rw-exclusive")
    assert list(work.iterdir()) == []
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("binary", "sample", "concurrent", "report"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    if sys.platform != "win32":
        parser.error("requires Windows")
    binary = args.binary.resolve(strict=True)
    sample = args.sample.resolve(strict=True)
    concurrent = args.concurrent.resolve(strict=True)
    with tempfile.TemporaryDirectory() as tmp:
        results = exercise(Path(tmp), binary, sample, concurrent)
    payload = dict(
        controller=hashlib.sha256(binary.read_bytes()).hexdigest(),
        sample=hashlib.sha256(sample.read_bytes()).hexdigest(),
        concurrent=hashlib.sha256(concurrent.read_bytes()).hexdigest(),
        results=results,
    )
    with args.report.open("x") as out:
        print(json.dumps(payload, indent=2, sort_keys=True), file=out)
    print("Windows workspace locks passed", len(results), "cases")


if __name__ == "__main__":
    main()
