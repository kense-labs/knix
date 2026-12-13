"""Time one real guest alongside independent short jobs in a single Windows shell."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import time

from windows_phases import Observer, batch
from windows_timing import lifetime

LABELS = ("alone", "python", "version")
WIDTH = 16


def schedule():
    for i in range(3):
        yield from LABELS[i:] + LABELS[:i]


def short_job(cmd, label, ready):
    start = time.perf_counter()
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL) as p:
        try:
            line = p.stdout.readline()
            printed = time.perf_counter()
            if label == "version":
                if json.loads(line)["name"] != "knix":
                    raise ValueError("unexpected version")
            elif line.strip() != b"minimal":
                raise ValueError("unexpected Python output")
            ready.append(printed)
            rc = p.wait(timeout=60)
            exited = time.perf_counter()
            if rc != 0 or p.stdout.read() or p.stderr.read():
                raise ValueError("wrong short job outcome")
            return dict(start=start, printed=printed, exited=exited, exit=rc, **lifetime(p))
        finally:
            if p.poll() is None:
                p.kill()


class Overlap(Observer):
    audit_late = True

    def __init__(self, pool, label, binary):
        super().__init__(pool)
        self.label = label
        self.binary = binary
        self.controls = []

    def start(self, jobs):
        super().start(jobs)
        self.proc = jobs[0][0]
        if self.label == "alone":
            return
        cmd = ([self.binary, "version", "--json"] if self.label == "version" else
               [sys.executable, "-I", "-S", "-c", "print('minimal',flush=True)"])
        ready = []
        self.controls = [self.pool.submit(short_job, cmd, self.label, ready) for _ in range(WIDTH)]
        until = time.perf_counter() + 20
        while len(ready) != WIDTH:
            for f in self.controls:
                if f.done():
                    f.result()
            if time.perf_counter() > until:
                raise TimeoutError("control readiness")
            time.sleep(.001)


def trial(binary, fixture, label):
    row = dict(label=label, width=1, status="FAIL")
    with ThreadPoolExecutor(WIDTH + 1) as pool:
        observer = Overlap(pool, label, binary)
        with tempfile.TemporaryDirectory() as tmp:
            try:
                batch(Path(tmp), binary, fixture, 1, row, observer=observer)
                row["status"] = "PASS"
            except TimeoutError:
                if row.get("late_verified") != 1:
                    raise
                row["error"] = "TimeoutError"
        row["samples"] = observer.samples()
        row.update(lifetime(observer.proc))
        controls = [f.result() for f in observer.controls]
        for control in controls:
            for name in ("start", "printed", "exited"):
                control[name] -= observer.released
        row["controls"] = controls
    return row


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("binary", "fixture", "out"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    if sys.platform != "win32":
        parser.error("Windows only")
    paths = dict(controller=args.binary, fixture=args.fixture, python=Path(sys.executable))
    hashes = {key: hashlib.sha256(path.read_bytes()).hexdigest() for key, path in paths.items()}
    failed = False
    with args.out.open("x") as stream:
        print(json.dumps(dict(system=platform.platform(), width=WIDTH, **hashes)), file=stream, flush=True)
        for label in schedule():
            row = trial(args.binary.resolve(), args.fixture.resolve(), label)
            print(json.dumps(row), file=stream, flush=True)
            print(label, row["status"], row["samples"][0]["exited"], flush=True)
            failed |= row["status"] != "PASS"
    raise SystemExit(int(failed))
