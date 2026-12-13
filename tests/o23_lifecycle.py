"""Check O23 writeback, quotas and teardown from outside the guest."""

import argparse
import json
import sys
from contextlib import ExitStack
import os
from pathlib import Path
import select
import subprocess
import tempfile
import time


PAGE = 4096
OUTPUT_LIMIT = 1024 * 1024
STDERR = b"o23-err\n"


def wait_ready(process, marker):
    deadline = time.monotonic() + 5
    while not marker.exists():
        status = process.poll()
        assert status is None, f"guest exited before {marker.name}: {status}"
        assert time.monotonic() < deadline, f"no {marker.name} from guest"
        time.sleep(0.01)


def workers(controller, handles):
    """Pin both Linux worker identities while the guest still holds resources."""
    # Capture descendants even if the worker hierarchy regresses.
    pids = []
    pending = [controller]
    while pending:
        parent = pending.pop()
        children = Path(f"/proc/{parent}/task/{parent}/children")
        descendants = [int(pid) for pid in children.read_text().split()]
        pending.extend(descendants)
        pids.extend(descendants)
    assert len(pids) == 2, f"expected both workers under {controller}, got {pids}"
    fds = []
    for pid in pids:
        fd = os.pidfd_open(pid)
        handles.callback(os.close, fd)
        fds.append(fd)
    assert not select.select(fds, [], [], 0)[0], "worker exited before teardown"
    return fds


def check_exclusive_file(path):
    """Prove that the Windows broker released its workspace file handles."""
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                       wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
    create.restype = wintypes.HANDLE
    close = kernel.CloseHandle
    close.argtypes = (wintypes.HANDLE,)
    close.restype = wintypes.BOOL
    handle = create(str(path), 0x80000000, 0, None, 3, 0x80, None)  # read, no sharing, OPEN_EXISTING
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    assert close(handle), "failed to close the exclusive host file handle"


def output_budget(windows):
    if not windows:
        return OUTPUT_LIMIT - len(STDERR)
    # The Windows transport charges a 16-byte header per successful write.
    header = 16
    full, rest = divmod(OUTPUT_LIMIT - len(STDERR) - header, PAGE + header)
    return full * PAGE + max(0, rest - header)


def expected_exit(case):
    return 124 if case == "timeout" else 42


def check_case(fixture, knix, case, row, exclusive=False):
    windows = os.name == "nt"
    with tempfile.TemporaryDirectory(prefix=f"knix-o23-{case}-") as directory, ExitStack() as handles:
        workspace = Path(directory)
        if knix is None:
            command = [fixture, case]
        else:
            if exclusive:
                row["workspace"] = "exclusive"
            command = [knix, "run", "--rw-exclusive" if exclusive else "--rw", workspace, "--cwd", "/work"]
            if case == "timeout":
                command += ["--timeout", "2000"]
            if case == "quota":
                command += ["--output-limit", "1"]
            command += ["--", fixture, case]
        with subprocess.Popen(command, cwd=workspace, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
            try:
                wait_ready(process, workspace / "o23-ready")
                fds = workers(process.pid, handles) if knix and not windows and case != "maps" else []
                children = []
                if windows:
                    import psutil
                    children = psutil.Process(process.pid).children(recursive=True)
                    assert children, "no live Windows worker"
                    row["workers"] = [child.pid for child in children]
                if case == "maps":
                    image = workspace / "o23-map.bin"
                    assert image.read_bytes() == b"synced!!" + bytes(2 * PAGE - 8), "MS_SYNC not visible to host"
                else:
                    image = workspace / "o23-child.bin"
                    assert image.read_bytes() == b"child-held\n", "child did not open and write its file"
                if case != "timeout":
                    (workspace / "o23-go").touch()
                stdout, stderr = process.communicate(timeout=10)
                expected = expected_exit(case)
                row["exit"] = process.returncode
                for child in children:
                    child.wait(timeout=3)
                    assert not child.is_running(), f"surviving Windows worker {child.pid}"
                if fds:
                    for fd in fds:
                        assert select.select([fd], [], [], 2)[0], f"{case}: a Linux worker survived launcher exit"
                row["workers_checked"] = len(children) + len(fds)
                assert process.returncode == expected, (case, process.returncode, expected, stdout[:100], stderr[:300])
                if case == "maps":
                    prefix = b"synced!!retainedfd-kept!on-exit!"
                    expected_bytes = prefix + bytes(2 * PAGE - len(prefix))
                    assert image.read_bytes() == expected_bytes, "truncated bytes reappeared or exit lost writes"
                elif windows:
                    check_exclusive_file(image)
                if case == "quota":
                    assert stderr == STDERR, ("combined quota stderr", stderr[:100])
                    assert len(stdout) == output_budget(windows) and stdout == b"Q" * len(stdout), (
                        "combined quota stdout", len(stdout), output_budget(windows), stdout[:100]
                    )
                else:
                    assert not stdout, stdout[:100]
                image.unlink()
                row["cleanup"] = "passed"
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=3)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--knix", type=Path, required=True)
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--report", type=Path)
    parser.add_argument("--exclusive", action="store_true", help="exercise Linux --rw-exclusive mounts")
    args = parser.parse_args()
    if args.repeat < 1 or not __debug__:
        parser.error("positive --repeat and enabled assertions required")
    fixture, knix = args.fixture.resolve(strict=True), args.knix.resolve(strict=True)
    cases = [(knix, case) for case in ("maps", "exit", "timeout", "quota")]
    if os.name != "nt":
        cases.insert(0, (None, "maps"))
    with ExitStack() as stack:
        report = stack.enter_context(args.report.open("w")) if args.report else None
        for attempt in range(1, args.repeat + 1):
            for runner, case in cases:
                mode = "Knix" if runner else "native"
                row = dict(attempt=attempt, mode=mode, case=case, status="FAIL")
                start = time.monotonic()
                try:
                    check_case(fixture, runner, case, row, args.exclusive)
                    row["status"] = "PASS"
                except Exception as exc:
                    row["error"] = repr(exc)
                    print(f"Round {attempt} {mode} {case} failed. Reproduce with", sys.executable,
                          *sys.argv, file=sys.stderr)
                    raise
                finally:
                    row["seconds"] = time.monotonic() - start
                    if report:
                        print(json.dumps(row), file=report, flush=True)
                print(f"O23 {mode} {case} passed ({attempt}/{args.repeat})", flush=True)


if __name__ == "__main__":
    main()
