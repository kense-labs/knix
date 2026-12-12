"""Sample a single Knix session at guest-confirmed quiescent points."""
import argparse
import json
import os
from pathlib import Path
import statistics
import subprocess
import tempfile
import time

import psutil


def snapshot(root):
    children = root.children(recursive=True)
    consoles = [p for p in children if os.name == "nt" and p.name().lower() == "conhost.exe"]
    children = [p for p in children if p not in consoles]
    if len(children) != 1:
        raise RuntimeError(f"Expected one idle worker, found {children}")
    values = {"consoles": [p.pid for p in consoles]}
    for role, proc in zip(("controller", "worker"), (root, children[0])):
        values[role] = dict(pid=proc.pid, rss=proc.memory_info().rss,
                            handles=proc.num_handles() if os.name == "nt" else proc.num_fds())
    return values


def verify(samples, seconds):
    warmup = 600 if seconds >= 1800 else seconds / 4
    window = warmup
    stable = [row for row in samples if row["seconds"] >= warmup]
    start = [row for row in stable if row["seconds"] < warmup + window]
    end = [row for row in stable if row["seconds"] >= seconds - window]
    if not start or not end or samples[-1]["seconds"] < seconds:
        raise RuntimeError("Incomplete monitoring windows")
    for role in ("controller", "worker"):
        if len({r[role]["pid"] for r in samples}) != 1:
            raise RuntimeError(f"{role} restarted")
        if len({r[role]["handles"] for r in stable}) != 1:
            raise RuntimeError(f"{role} idle handle count changed")
        before, after = [statistics.median(r[role]["rss"] for r in rows) for rows in (start, end)]
        if after - before > max(8 * 1024**2, before / 10):
            raise RuntimeError(f"{role} RSS growth {before} -> {after}")


def run(args, report):
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        ready = work / "o23-ready"
        command = [args.knix.resolve(), "run", "--timeout", str((args.seconds + 90) * 1000),
                   "--rw", work, "--cwd", "/work", "--", args.fixture.resolve(), "resident"]
        rows = []
        start = time.monotonic()
        with subprocess.Popen(command) as process:
            try:
                root = psutil.Process(process.pid)
                while True:
                    deadline = time.monotonic() + 60
                    while not ready.exists():
                        if process.poll() is not None or time.monotonic() > deadline:
                            raise RuntimeError(f"Missing checkpoint after {len(rows)} batches, exit={process.poll()}")
                        time.sleep(.05)
                    # Let the guest close the marker and enter its nanosleep.
                    time.sleep(.1)
                    sample = snapshot(root)
                    elapsed = time.monotonic() - start
                    sample.update(seconds=elapsed, cycles=(len(rows) + 1) * 100)
                    rows.append(sample)
                    print(json.dumps(sample), file=report, flush=True)
                    if len(rows) == 1 or len(rows) % 100 == 0:
                        print(f"{elapsed:.1f}s: {sample}", flush=True)
                    ready.unlink()
                    if elapsed >= args.seconds:
                        descendants = root.children(recursive=True)
                        (work / "stop").touch()
                    else:
                        time.sleep(min(2, args.seconds / 50))
                    (work / "o23-go").touch()
                    if elapsed >= args.seconds:
                        break
                if process.wait(timeout=15) != 42:
                    raise RuntimeError(f"resident exit={process.returncode}")
                for child in descendants:
                    child.wait(timeout=5)
                    if child.is_running():
                        raise RuntimeError(f"Surviving descendant {child}")
                verify(rows, args.seconds)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=5)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--knix", required=True, type=Path)
    parser.add_argument("--seconds", type=int, default=7200)
    parser.add_argument("--report", required=True, type=Path)
    args = parser.parse_args()
    if not 20 <= args.seconds <= 10710:
        parser.error("duration must be 20..10710 seconds")
    with args.report.open("w") as report:
        run(args, report)
        print(json.dumps({"status": "PASS", "seconds": args.seconds}), file=report)
