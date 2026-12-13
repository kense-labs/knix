"""Check how long plain processes remain alive after simultaneous release."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time

PYTHON = """import sys
print("ready", flush=True)
if sys.stdin.read(1) != "g":
    sys.exit(1)
print("released", flush=True)
sys.exit(42)
"""


def batch(cmd, width, output):
    jobs = []
    start = time.perf_counter()
    with ThreadPoolExecutor(width) as pool:
        try:
            for index in range(width):
                jobs.append(subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                             stderr=subprocess.PIPE))
            ready = [pool.submit(p.stdout.readline) for p in jobs]
            for line in ready:
                if line.result(timeout=max(.1, start+50-time.perf_counter())).strip() != b"ready":
                    raise ValueError("missing barrier")
            if any(p.poll() is not None for p in jobs):
                raise ValueError("early exit")
            release = time.perf_counter()

            def observe(p):
                line = p.stdout.readline()
                printed = time.perf_counter()
                rc = p.wait(timeout=max(.1, release+90-time.perf_counter()))
                signal = time.perf_counter()
                if rc != 42 or line.strip() != b"released" or p.stdout.read() or p.stderr.read():
                    raise ValueError("bad control result")
                return [printed-release, signal-release]

            observations = [pool.submit(observe, p) for p in jobs]
            for p in jobs:
                p.stdin.write(b"g\n")
                p.stdin.flush()
            sent = time.perf_counter()
            for p in jobs:
                try:
                    p.wait(timeout=max(0, sent+15-time.perf_counter()))
                except subprocess.TimeoutExpired:
                    break
            alive = sum(p.poll() is None for p in jobs)
            elapsed = time.perf_counter()-sent
            samples = [r.result(timeout=max(.1, sent+90-time.perf_counter())) for r in observations]
            # Both the original deadline and actual completion times are retained.
            passed = not alive and max(r[1] for r in samples) - (sent-release) <= 15
            row = dict(width=width, program=Path(cmd[0]).name,
                       sha256=hashlib.sha256(Path(cmd[0]).read_bytes()).hexdigest(),
                       ready_seconds=release-start, release_seconds=sent-release,
                       observed_seconds=elapsed, alive=alive, samples=samples, passed=passed)
            print(json.dumps(row), file=output, flush=True)
            print(row["program"], width, alive, elapsed, passed, flush=True)
            return passed
        finally:
            for p in jobs:
                if p.poll() is None:
                    p.kill()
                p.wait(timeout=5)
                for stream in (p.stdin, p.stdout, p.stderr):
                    stream.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("control", type=Path)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    ok = True
    with args.report.open("x") as report:
        for width in (1, 8, 32):
            for command in ([sys.executable, "-I", "-S", "-c", PYTHON], [args.control.resolve()]):
                ok &= batch(command, width, report)
    if not ok:
        raise SystemExit(1)
