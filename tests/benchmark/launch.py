"""Paired short-job and live concurrency measurements for two local Knix packages."""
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
from concurrency import batch
from package_smoke import stage


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def percentiles(values):
    samples = sorted(values)
    if len(samples) != 101 or not all(type(x) is int and x > 0 for x in samples):
        raise ValueError("missing launch samples")
    return {f"p{p}_ns": samples[(len(samples)*p + 99)//100 - 1] for p in (50, 95, 99)}


def summarize(rows):
    summary = {}
    for name, values in rows.items():
        stats = percentiles(values["launch_ns"])
        for width in (1, 8, 32, 64):
            batches = [r for r in values["live"] if r["width"] == width]
            if len(batches) != 3 or not all(r["workers"] >= width and r["rss_sum"] > 0 and
                                            0 < r["ready_seconds"] <= r["elapsed"] for r in batches):
                raise ValueError("missing live batches")
            stats[str(width)] = dict(jobs_sec=median(width / r["elapsed"] for r in batches),
                                     rss_sum=median(r["rss_sum"] for r in batches),
                                     ready_seconds=median(r["ready_seconds"] for r in batches))
        summary[name] = stats
    return summary


def measure(args, root, journal):
    def save(**event):
        print(json.dumps(event), file=journal, flush=True)

    binaries = {}
    rows = {}
    for name, directory in (("baseline", args.previous), ("candidate", args.current)):
        binary, manifest = stage(directory, root / name)
        binaries[name] = binary
        rows[name] = dict(version=manifest["version"], controller=sha(binary), live=[], launch_ns=[])
    if rows["baseline"]["controller"] == rows["candidate"]["controller"]:
        raise ValueError("identical controllers")
    save(controllers={k: v["controller"] for k,v in rows.items()})
    sample = binaries["candidate"].with_name("example.elf")
    # Use the same ELF for both versions. Include process creation, greeting and exit.
    for pair in range(106):
        for name in (list(binaries) if pair % 2 == 0 else reversed(binaries)):
            start = time.perf_counter_ns()
            child = subprocess.run([binaries[name], "run", "--", sample], capture_output=True, timeout=15)
            elapsed = time.perf_counter_ns() - start
            if child.returncode != 42 or child.stdout != b"hello from knix\n" or child.stderr:
                raise RuntimeError((name, pair, child.returncode))
            save(pair=pair, name=name, elapsed_ns=elapsed, warmup=pair < 5)
            if pair >= 5:
                rows[name]["launch_ns"].append(elapsed)
    for repeat in range(3):
        for index, width in enumerate((1, 8, 32, 64)):
            for name in (list(binaries) if (repeat + index) % 2 == 0 else reversed(binaries)):
                result = {}
                try:
                    with tempfile.TemporaryDirectory() as work:
                        batch(Path(work), binaries[name], args.fixture.resolve(), width, result)
                except Exception as exc:
                    save(repeat=repeat, name=name, width=width, error=type(exc).__name__, **result)
                    raise
                save(repeat=repeat, name=name, width=width, **result)
                rows[name]["live"].append(dict(width=width, **result))
                print(repeat, width, name, result["elapsed"], flush=True)
    return dict(system=platform.system(), arch=platform.machine(), warmup=5, sample=sha(sample),
                fixture=sha(args.fixture), results=rows, summary=summarize(rows))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("previous", "current", "fixture", "output"):
        parser.add_argument(arg, type=Path)
    args = parser.parse_args()
    with args.output.with_suffix(".events.jsonl").open("x") as journal, tempfile.TemporaryDirectory() as tmp:
        result = measure(args, Path(tmp), journal)
        with args.output.open("x") as report:
            json.dump(result, report, indent=2)
        print(json.dumps(result["summary"]))
