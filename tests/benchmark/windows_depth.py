"""Pair direct and one-level deeper launches within a single Windows SSH command."""
import argparse
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from windows_context import fingerprint, run


def sample(label, deadline):
    time.sleep(max(0, deadline - time.perf_counter()))
    start = time.perf_counter()
    return dict(start=start, **run(label, paths[label], fixed, subprocess.PIPE))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("control", "knix", "report"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--worker", action="store_true")
    args = parser.parse_args()
    if sys.platform != "win32":
        parser.error("Windows only")
    paths = {"c": args.control.resolve(), "knix": args.knix.resolve(), "python": Path(sys.executable)}
    fixed = {key: os.environ[key] for key in ("SystemRoot", "ComSpec", "TEMP", "TMP", "USERPROFILE", "WINDIR")}
    fixed["PATH"] = str(Path(fixed["SystemRoot"]) / "System32")
    identity = dict(system=platform.platform(), cwd=fingerprint(os.fsencode(Path.cwd())),
                    fixed=fingerprint(json.dumps(fixed, sort_keys=True).encode()),
                    sha256={k: fingerprint(p.read_bytes()) for k, p in paths.items()})
    if args.worker:
        print(json.dumps(identity), flush=True)
        for line in sys.stdin:
            print(json.dumps(sample(*json.loads(line))), flush=True)
        sys.exit(0)
    with args.report.open("x") as out, subprocess.Popen(
            [sys.executable, *sys.argv, "--worker"], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, text=True) as worker:
        try:
            if json.loads(worker.stdout.readline()) != identity:
                raise ValueError("worker identity mismatch")
            print(json.dumps(identity), file=out, flush=True)
            for label in ("c", "knix", "knix", "c", "c", "knix"):
                deadline = time.perf_counter() + .1
                print(json.dumps([label, deadline]), file=worker.stdin, flush=True)
                outer = sample(label, deadline)
                inner = json.loads(worker.stdout.readline())
                skew = inner.pop("start") - outer.pop("start")
                print(json.dumps(dict(outer=outer, inner=inner, skew=skew)), file=out, flush=True)
                print(label, skew, outer["after_output"], inner["after_output"], flush=True)
            worker.stdin.close()
            if worker.wait(timeout=30):
                raise RuntimeError("worker failed")
        finally:
            if worker.poll() is None:
                worker.kill()
