"""Compare regular-file vector transfers against native Linux in fresh directories."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def exercise(binary, fixture):
    rows = []
    for operation in ("read", "write", "pread", "pwrite"):
        for case in ("valid", "first", "late", "alias"):
            if operation.endswith("write") and case == "alias":
                continue
            initial = bytes(8) + b"Z"
            expected = b"AB" + initial[2:] if operation.endswith("write") and case == "valid" else initial
            modes = ("--rw", "--rw-exclusive") if sys.platform == "win32" else ("native", "--rw", "--rw-exclusive")
            for mode in modes:
                with tempfile.TemporaryDirectory() as tmp:
                    path = Path(tmp) / "data"
                    path.write_bytes(initial)
                    cmd = [] if mode == "native" else [binary, "run", mode, tmp, "--cwd", "/work", "--"]
                    p = subprocess.run([*cmd, fixture, operation, case], cwd=tmp, capture_output=True, timeout=30)
                    if p.stdout or p.stderr or list(path.parent.iterdir()) != [path]:
                        raise ValueError((operation, case, mode, p.returncode, p.stderr[:100]))
                    actual = path.read_bytes()
                    rows.append(dict(operation=operation, case=case, mode=mode, exit=p.returncode,
                                     data=actual.hex(), passed=p.returncode == 42 and actual == expected))
    return rows


if __name__ == "__main__":
    binary, fixture = [Path(p).resolve(strict=True) for p in sys.argv[1:3]]
    records = exercise(binary, fixture)
    report = dict(controller=hashlib.sha256(binary.read_bytes()).hexdigest(),
                  fixture=hashlib.sha256(fixture.read_bytes()).hexdigest(), records=records)
    with Path(sys.argv[3]).open("x") as out:
        print(json.dumps(report, indent=2), file=out)
    failed = [r for r in records if not r["passed"]]
    print(len(records), "tests,", len(failed), "failures")
    for r in failed:
        print(r["mode"], r["operation"], r["case"], r["exit"], r["data"])
    sys.exit(bool(failed))
