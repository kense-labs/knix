"""Paired Linux writev timings with identical payload and a varying table length."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
from statistics import median
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from package_smoke import stage

WIDTHS = (1, 8, 1024)
MODES = ("previous", "current")
TRIALS = 20


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def schedule():
    for rep in range(TRIALS + 2):
        for n in range(len(WIDTHS)):
            width = WIDTHS[(rep + n) % len(WIDTHS)]
            for mode in MODES[::(-1 if (rep + n) % 2 else 1)]:
                yield rep, width, mode


def measure(previous, current, fixture, directory, out):
    bins = {}
    packages = {}
    for name, source in zip(MODES, (previous, current)):
        binary, manifest = stage(source, directory / name)
        if not manifest["target"].startswith("linux-"):
            raise ValueError("Linux only")
        archive, = source.glob("*.zip")
        packages[name] = dict(zip=sha(archive), controller=sha(binary))
        bins[name] = binary
    header = dict(arch=platform.machine(), fixture=sha(fixture), packages=packages, calls=512)
    print(json.dumps(header), file=out, flush=True)
    for width in WIDTHS:
        run([fixture, str(width)])
    for rep, width, mode in schedule():
        elapsed = run([bins[mode], "run", "--timeout", "15000", "--", fixture, str(width)])
        print(json.dumps([rep, width, mode, elapsed]), file=out, flush=True)
    if sha(fixture) != header["fixture"] or any(sha(bins[k]) != packages[k]["controller"] for k in MODES):
        raise ValueError("binary changed")
    print(json.dumps(dict(complete=True)), file=out)


def run(argv):
    start = time.perf_counter_ns()
    p = subprocess.run(argv, capture_output=True, timeout=20)
    elapsed = time.perf_counter_ns() - start
    if (p.returncode, p.stdout, p.stderr) != (42, b"Z"*512, b""):
        raise ValueError((p.returncode, len(p.stdout), p.stderr[:100]))
    return elapsed


def audit(rows, header):
    if rows[0] != header or rows[-1] != dict(complete=True):
        raise ValueError("changed inputs or incomplete run")
    samples = {}
    if len(rows) != 2 + len(list(schedule())):
        raise ValueError("incomplete schedule")
    for (rep, width, mode), row in zip(schedule(), rows[1:-1]):
        if row[:3] != [rep, width, mode] or len(row) != 4 or type(row[3]) != int or row[3] <= 0:
            raise ValueError("invalid trial")
        samples[rep, width, mode] = row[3]
    result = {}
    for width in WIDTHS:
        pairs = [(samples[i, width, "previous"], samples[i, width, "current"]) for i in range(2, TRIALS+2)]
        result[width] = dict(previous_ms=median(a for a, b in pairs)/1e6,
                             current_ms=median(b for a, b in pairs)/1e6,
                             elapsed_ratio=median(b/a for a, b in pairs),
                             slower=sum(b > a for a, b in pairs))
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("previous", "current", "fixture", "report"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as work, args.report.open("x") as out:
        measure(args.previous, args.current, args.fixture.resolve(), Path(work), out)
    rows = [json.loads(line) for line in args.report.read_bytes().splitlines()]
    print(audit(rows, rows[0]))
