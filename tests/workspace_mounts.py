"""Check every possible Linux writable mount slot with real host directory locks."""
import argparse
from contextlib import contextmanager, ExitStack
import fcntl
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

from mount_matrix import capacity


@contextmanager
def locked(path, mode):
    fd = os.open(path, os.O_DIRECTORY | os.O_RDONLY)
    try:
        fcntl.flock(fd, mode | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def exercise(root, binary, fixture):
    workspace = root / "workspace"
    workspace.mkdir()
    token = root / "input"
    token.write_bytes(b"knix")
    output = workspace / "result"
    limit = capacity()
    rows = []
    grants = []
    busy = b"knix: workspace busy or locking unavailable\n"
    full = b"knix: invalid writable workspace mount\n"

    def check(flag, expected_error=b""):
        argv = [binary, "run", *grants]
        if flag:
            argv.extend(["--ro", "/input", token, flag, workspace])
        proc = subprocess.run([*argv, "--", fixture], capture_output=True, timeout=15)
        expected = 126 if expected_error else (0 if flag else 42)
        stdout = b"" if expected_error else b"hello from knix\n"
        if (proc.returncode, proc.stdout, proc.stderr) != (expected, stdout, expected_error):
            raise ValueError((len(grants)//3, flag, proc.returncode, proc.stdout, proc.stderr))
        if flag and not expected_error:
            if output.read_bytes() != b"knix":
                raise ValueError("wrong workspace writeback")
            output.unlink()
        if list(workspace.iterdir()):
            raise ValueError("unexpected workspace data")
        return proc.returncode

    with ExitStack() as stack:
        for n in range(limit + 1):
            row = dict(read_only=n, no_workspace=check(None))
            if n == limit:
                row.update(full=check("--rw-exclusive", full), full_shared=check("--rw", full))
                rows.append(row)
                break
            with locked(workspace, fcntl.LOCK_EX):
                row.update(deny_shared=check("--rw", busy), deny_exclusive=check("--rw-exclusive", busy))
            with locked(workspace, fcntl.LOCK_SH):
                row.update(allow_shared=check("--rw"), conflict=check("--rw-exclusive", busy))
            row["exclusive"] = check("--rw-exclusive")
            rows.append(row)
            path = root / str(n)
            path.mkdir()
            stack.enter_context(locked(path, fcntl.LOCK_EX))
            grants.extend(["--ro-dir", f"/read{n}", path])
        if any(list((root / str(i)).iterdir()) for i in range(limit)):
            raise ValueError("unexpected read-only directory write")
    return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("binary", "fixture", "report"):
        parser.add_argument(arg, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        rows = exercise(Path(tmp), args.binary.resolve(), args.fixture.resolve())
    result = dict(controller=hashlib.sha256(args.binary.read_bytes()).hexdigest(),
                  fixture=hashlib.sha256(args.fixture.read_bytes()).hexdigest(), rows=rows)
    with args.report.open("x") as stream:
        print(json.dumps(result, indent=2), file=stream)
    print("Linux workspace selection passed", sum(len(row)-1 for row in rows), "launches")
