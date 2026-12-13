"""Measure real Windows workspace writeback, controller relay and process exit."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import platform
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from concurrency import batch


def sample_waits(proc, relay, done):
    import psutil
    from windows_chain import chain
    observations = []
    for target in (.75, 15.1):
        if done.wait(max(0, relay + target - time.perf_counter())):
            break
        data = dict(start=time.perf_counter()-relay)
        try:
            threads = psutil.Process(proc.pid).threads()
            data["threads"] = len(threads)
            if len(threads) == 1 and not done.is_set() and proc.poll() is None:
                data.update(chain(proc.pid, threads[0].id))
        except (psutil.Error, OSError, ValueError) as exc:
            data["error"] = type(exc).__name__
        data.update(end=time.perf_counter()-relay, signaled=done.is_set())
        observations.append(data)
    return observations


class Observer:
    def __init__(self, pool, hold=None, trace_exit=False):
        self.trace_exit = trace_exit
        self.hold = hold
        self.delay = None
        self.pool = pool
        self.readers = {}
        self.written = {}
        self.released = None

    def observe(self, proc, n):
        # run() relays exactly n bytes after admission has returned. Do not
        # wait for pipe EOF before timestamping this first complete token.
        with proc.stdout, proc.stderr:
            token = proc.stdout.read(n)
            relay = time.perf_counter()
            extra = {}
            if self.trace_exit:
                from windows_timing import lifetime
                done = threading.Event()
                probe = self.pool.submit(sample_waits, proc, relay, done)
            proc.wait()
            exited = time.perf_counter()
            if self.trace_exit:
                done.set()
                extra = dict(waits=probe.result(), **lifetime(proc))
            out = token + proc.stdout.read()
            err = proc.stderr.read()
        return out, err, relay, exited, extra

    def start(self, jobs):
        for proc, work, _, token in jobs:
            self.readers[proc] = (work, token, self.pool.submit(self.observe, proc, len(token)))

        if self.hold is not None:
            start = time.perf_counter()
            if self.hold:
                time.sleep(self.hold)
            self.delay = time.perf_counter() - start

    def collect(self, proc, budget):
        return self.readers[proc][2].result(timeout=budget)[:2]

    def samples(self):
        if self.released is None:
            return []
        rows = []
        for proc, (work, token, reader) in self.readers.items():
            out, err, relay, exited, extra = reader.result()
            rows.append(dict(writeback=self.written[work]-self.released if work in self.written else None,
                             relay=relay-self.released, exited=exited-self.released,
                             exit=proc.returncode, output_ok=token == out and not err, **extra))
        return rows


def measure(binary, fixture, width, stream, hold=None, trace_exit=False, *, study_all=False):
    row = dict(width=width, status="FAIL")
    with ThreadPoolExecutor(width * (2 if trace_exit else 1)) as pool:
        observer = Observer(pool, hold, trace_exit)
        observer.audit_late = study_all
        try:
            with tempfile.TemporaryDirectory() as tmp:
                batch(Path(tmp), binary, fixture, width, row, observer=observer)
            row["status"] = "PASS"
        except Exception as exc:
            row["error"] = type(exc).__name__
        finally:
            try:
                if hold is not None:
                    row.update(hold=hold, delay=observer.delay)
                row["samples"] = observer.samples()
            except Exception as exc:
                row.update(status="FAIL", observation_error=type(exc).__name__)
            print(json.dumps(row), file=stream, flush=True)
            print(width, row["status"], row.get("writeback_seconds"), row.get("exit_seconds"),
                  row.get("error", ""), flush=True)
    if study_all and row["status"] != "PASS":
        if not (row.get("error") == "TimeoutError" and row.get("late_verified") == width
                and "observation_error" not in row):
            raise SystemExit(1)
    return row["status"] == "PASS"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("knix", type=Path)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("report", type=Path)
    parser.add_argument("--rounds", type=int, choices=range(1, 11), default=3)
    study = parser.add_mutually_exclusive_group()
    study.add_argument("--study-all", action="store_true",
                       help="continue after verified late results, retain every failure and nonzero exit")
    study.add_argument("--trace-exit", action="store_true",
                       help="sample per-controller waits and kernel process time after relay")
    study.add_argument("--hold-study", action="store_true",
                        help="vary time spent at the ready barrier for a single live guest")
    args = parser.parse_args()
    if sys.platform != "win32":
        parser.error("Windows only")
    binary, fixture = args.knix.resolve(strict=True), args.fixture.resolve(strict=True)
    if args.trace_exit:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import windows_chain, windows_timing
    with args.report.open("x") as report:
        protocol = {"study_all": True} if args.study_all else {}
        print(json.dumps(dict(system=platform.platform(), rounds=args.rounds, **protocol,
                              controller=hashlib.sha256(binary.read_bytes()).hexdigest(),
                              fixture=hashlib.sha256(fixture.read_bytes()).hexdigest())), file=report, flush=True)
        if args.hold_study:
            for i in range(args.rounds):
                for j in range(3):
                    if not measure(binary, fixture, 1, report, (0, 1, 3)[(i+j) % 3]):
                        raise SystemExit(1)
            raise SystemExit(0)
        failed = False
        for _ in range(args.rounds):
            for width in (1, 8, 32, 64):
                if not measure(binary, fixture, width, report, trace_exit=args.trace_exit, study_all=args.study_all):
                    failed = True
                    if not args.study_all:
                        raise SystemExit(1)
        if failed:
            raise SystemExit(1)
