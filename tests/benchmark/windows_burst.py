"""Compare concurrent Windows process exits without guest execution."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import platform
import sys
import threading
import time

from windows_timing import probe


def burst(label, program, width):
    gate = threading.Barrier(width, timeout=30)

    def start():
        gate.wait()
        t = time.perf_counter()
        result = probe(label, program, "inherit")
        result["start"] = t
        return result

    with ThreadPoolExecutor(width) as pool:
        samples = list(pool.map(lambda _: start(), range(width)))
    first = min(row["start"] for row in samples)
    for row in samples:
        row["start"] -= first
    return dict(width=width, samples=samples)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("control", "knix", "report"):
        parser.add_argument(arg, type=Path)
    args = parser.parse_args()
    if sys.platform != "win32":
        parser.error("Windows only")
    programs = {"c": args.control.resolve(), "knix": args.knix.resolve(), "python": Path(sys.executable)}
    with args.report.open("x") as report:
        print(json.dumps(dict(system=platform.platform(),
                              sha256={k: hashlib.sha256(p.read_bytes()).hexdigest() for k, p in programs.items()})),
              file=report, flush=True)
        for width in (1, 8, 32):
            for label, path in programs.items():
                row = burst(label, path, width)
                print(json.dumps(row), file=report, flush=True)
                print(label, width, max(s["signaled_ms"]-s["first_ms"] for s in row["samples"]), flush=True)
