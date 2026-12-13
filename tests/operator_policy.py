"""Exercise the installed operator CLI against a verified native package."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from package_smoke import stage


def exercise(root):
    private = "private-policy-value"
    image = str(root / "example.elf")
    base = {"schema": 1, "image": image, "args": ["--rw", private], "env": {"TOKEN": private}}
    policy = root / "launch.json"
    previous = root / "old.json"
    tool = root / "knixctl.py"

    rejected, reports, unavailable = {}, {}, {}

    def call(code, *args):
        proc = subprocess.run([sys.executable, "-I", tool, *args], capture_output=True, timeout=30)
        if proc.returncode != code or private.encode() in proc.stdout + proc.stderr:
            raise RuntimeError(("unexpected operator response", code, proc.returncode))
        if code == 2 and args[0] == "check":
            assert json.loads(proc.stderr) == {"schema": 1, "error": "invalid_policy"} and not proc.stdout
            return proc.returncode
        if code == 125 and sys.platform == "linux":
            assert json.loads(proc.stderr) == {"schema": 1, "error": "report_unavailable"} and not proc.stdout
            return proc.returncode
        return proc.stdout

    def write(obj):
        policy.write_bytes(json.dumps(obj).encode())

    seen = set()

    def launch(name, expected, phase, *args):
        directory = root / name
        output = call(expected, "run", policy, "--report", directory, *args)
        data = (directory / "report.json").read_bytes()
        with zipfile.ZipFile(directory / "diagnostics.zip") as bundle:
            assert bundle.namelist() == ["report.json"] and bundle.read("report.json") == data
        record = json.loads(data)
        assert record["phase"] == phase and record["exit"] == expected and record["elapsed_ns"] > 0
        assert len(bytes.fromhex(record["run_id"])) == 16 and record["run_id"] not in seen
        seen.add(record["run_id"])
        if phase == "controller_exit":
            assert record["outcome"] == ("unknown" if expected in (124, 125, 126, 127) else "returned")
            assert 0 < record["launch_elapsed_ns"] <= record["elapsed_ns"]
        else:
            assert "launch_elapsed_ns" not in record and "outcome" not in record
        assert private not in data.decode() and str(root) not in data.decode() and b"hello from knix" not in data
        assert data == json.dumps(record, separators=(",", ":"), sort_keys=True).encode() + b"\n"
        reports[name] = dict(report=record, archived_sha256=hashlib.sha256(data).hexdigest())
        return output, record

    invalid = {
        "exclusive_missing_rw": dict(exclusive_workspace=True),
        "exclusive_number": dict(exclusive_workspace=1, rw=str(root)),
        "boolean_schema": dict(schema=True),
        "newer_schema": dict(schema=2),
        "fractional_schema": dict(schema=1.0),
        "unknown_field": dict(network=True),
        "relative_image": dict(image="relative"),
        "timeout_low": dict(timeout_ms=99),
        "timeout_high": dict(timeout_ms=259290001),
        "uid_high": dict(uid=4294967295),
        "gid_low": dict(gid=-1),
        "fds_low": dict(max_fds=7),
        "boolean_procs": dict(max_procs=True),
        "output_high": dict(output_mb=65),
        "memory_high": dict(memory_mb=257),
        "nice_high": dict(nice=41),
        "rtprio_high": dict(rtprio=100),
        "tty_stdin": dict(tty=True, stdin=image),
        "args_type": dict(args="--rw"),
        "env_name": dict(env={"A=B": private}),
        "env_nul": dict(env={"A": "a\0b"}),
        "ro_parent": dict(ro={"/a/../b": image}),
        "ro_root": dict(ro_dir={"/": image}),
        "overlap_work": dict(rw=str(root), ro={"/work/x": image}),
        "overlap_ro": dict(ro={"/a": image}, ro_dir={"/a/b": image}),
        "duplicate_schema": b'{"schema":1,"schema":1,"image":"/invalid"}',
        "truncated": b"{",
        "nested": b"[" * 2000,
        "oversized": b" " * 65537,
        "duplicate_env": json.dumps(base).replace('"TOKEN":', '"TOKEN":"foo","TOKEN":').encode(),
    }
    for case, bad in invalid.items():
        if isinstance(bad, bytes):
            policy.write_bytes(bad)
        else:
            write(dict(base, **bad))
        rejected[case] = call(2, "check", policy)

    write(base)
    previous.write_bytes(policy.read_bytes())
    old = json.loads(call(0, "check", policy))["policy_sha256"]
    write(dict(reversed(list(base.items()))))
    assert json.loads(call(0, "check", policy))["policy_sha256"] == old
    launch("mismatch", 2, "digest_mismatch", "--expect", "0" * 64)
    unavailable["reuse"] = call(125, "run", policy, "--report", root / "mismatch")
    write(dict(base, image=str(root / private)))
    _, failure = launch("missing", 126, "image_rejected")
    assert failure["inspect"]["error"] == "read_failed"
    (root / private).write_bytes(b"not ELF")
    _, failure = launch("malformed", 126, "image_rejected")
    assert failure["inspect"]["error"] == "elf_rejected"
    if sys.platform not in ("linux", "win32"):
        write(dict(base, rw=str(root), exclusive_workspace=True))
        call(2, "check", policy)
    write(base)
    if sys.platform == "darwin":
        launch("mac", 125, "unavailable")
        return
    output, record = launch("bare", 42, "controller_exit", "--expect", old)
    assert output == b"hello from knix\n" and record["returncode"] == 42
    work = root / "work"
    work.mkdir()
    source = root / "input"
    source.write_bytes(b"knix")
    grants = dict(base, rw=str(work), ro={"/input": str(source)}, cwd="/work", uid=1000, gid=1000,
                  timeout_ms=5000, max_fds=64, memory_mb=64, max_procs=8, output_mb=1)
    write(grants)
    delta = json.loads(call(0, "check", policy, "--previous", previous))
    assert delta["changed"] == sorted(grants.keys() - base.keys()) and delta["previous_sha256"] == old
    unavailable["under_rw"] = call(125, "run", policy, "--report", work / "reports")
    launch("stale", 2, "digest_mismatch", "--expect", old)
    assert not list(work.iterdir())
    output, record = launch("write", 0, "controller_exit", "--previous", previous,
                            "--expect", delta["policy_sha256"])
    assert output == b"hello from knix\n" and all(record[k] == v for k, v in delta.items())
    assert (work / "result").read_bytes() == source.read_bytes() == b"knix"
    if sys.platform in ("linux", "win32"):
        (work / "result").unlink()  # The fixture creates its output with O_EXCL.
        write(dict(grants, exclusive_workspace=True))
        unavailable["under_exclusive"] = call(125, "run", policy, "--report", work / "exclusive-reports")
        if sys.platform == "linux":
            import fcntl
            import os
            fd = os.open(work, os.O_DIRECTORY | os.O_RDONLY)
            try:
                fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
                launch("busy", 126, "controller_exit")
            finally:
                os.close(fd)
        else:
            import ctypes
            from ctypes import wintypes
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.CreateFileW.restype = wintypes.HANDLE
            k32.LockFileEx.restype = wintypes.BOOL
            handle = k32.CreateFileW(str(work) + ":knix-workspace-lock", 0x80000000, 7, None, 4, 0, None)
            assert handle != wintypes.HANDLE(-1).value
            try:
                ov = (wintypes.DWORD * 8)()
                assert k32.LockFileEx(handle, 1, 0, 1, 0, ov)
                launch("busy", 126, "controller_exit")
            finally:
                k32.CloseHandle(handle)
        assert not list(work.iterdir())
        launch("exclusive", 0, "controller_exit")
        assert (work / "result").read_bytes() == b"knix"
    source.write_bytes(b"wait")
    write(dict(grants, timeout_ms=1000))
    _, record = launch("timeout", 124, "controller_exit")
    assert record["returncode"] == 124
    if "--evidence" in sys.argv:
        receipt = dict(tool=hashlib.sha256(tool.read_bytes()).hexdigest(), rejected=rejected,
                       unavailable=unavailable, reports=reports)
        print("operator evidence", json.dumps(receipt, sort_keys=True))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    with tempfile.TemporaryDirectory(prefix="private-policy-value ") as tmp:
        install = Path(tmp)
        stage(Path(sys.argv[1]), install)
        exercise(install)
    print("installed operator policy, audit and redaction passed")
