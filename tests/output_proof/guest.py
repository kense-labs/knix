"""Check the exact stdout/stderr payload at a shared one MiB quota."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

CASES = ("exact", "over", "vector", "vector-over", "vector-exhausted", "edge", "edge-one",
         "table-limits", "table-last", "table-size")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def expected(case, windows):
    if case.startswith("table-"):
        return b"", b"Z" if case == "table-last" else b""
    stdout = b"A" * (4096 * (127 if windows else 128))
    stderr = b"A" * (4096 * 127)
    if case.startswith("vector"):
        stderr += b"B" + b"A"*4095
    elif case == "edge":
        stderr += b"A"*4096
    elif case == "edge-one":
        stderr += b"A"*4095
        stdout += b"B"
    else:
        stderr += b"B"
        stdout += b"A"*4095
    return stdout, stderr


def summary(case, out, err):
    return dict(case=case, exit=42, stdout=len(out), stderr=len(err), stdout_sha256=sha(out), stderr_sha256=sha(err))


def test(binary, fixture):
    windows = sys.platform == "win32"
    system = "windows" if windows else "linux"
    records = []
    for case in CASES:
        proc = subprocess.run([binary, "run", "--timeout", "15000", "--output-limit", "1", "--",
                               fixture, system, case], capture_output=True, timeout=45)
        if proc.returncode != 42 or (proc.stdout, proc.stderr) != expected(case, windows):
            raise ValueError((case, proc.returncode, len(proc.stdout), len(proc.stderr), proc.stderr[:80]))
        records.append(summary(case, proc.stdout, proc.stderr))
    return dict(schema=1, system=system, controller=sha(binary.read_bytes()),
                fixture=sha(fixture.read_bytes()), results=records)


if __name__ == "__main__":
    report = test(Path(sys.argv[1]).resolve(strict=True), Path(sys.argv[2]).resolve(strict=True))
    with Path(sys.argv[3]).open("x") as output:
        print(json.dumps(report, indent=2, sort_keys=True), file=output)
    print(report["system"], len(report["results"]), "quota boundary tests passed")
