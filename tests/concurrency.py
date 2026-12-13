"""Exercise live, overlapping guests with separate grants and unique output."""
import argparse
import json
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time


def verify_job(proc, work, source, token, out, err):
    if proc.returncode != 42 or out != token or err:
        raise RuntimeError((work.name, proc.returncode, err[:256]))
    if source.read_bytes() != token or (work / "result").read_bytes() != token:
        raise RuntimeError(f"unexpected data for {work.name}")
    if {p.name for p in work.iterdir()} != {"go", "ready", "result"}:
        raise RuntimeError(f"unexpected files for {work.name}")


def descendants(parent, method, trace):
    """Snapshot one child tree. Only a stable fixture barrier guarantees complete membership."""
    if method == "psutil" or sys.platform != "linux":
        return parent.children(recursive=True)
    import psutil
    found = {}
    pending = [parent]
    try:
        while pending:
            node = pending.pop()
            threads = Path("/proc") / str(node.pid) / "task"
            for thread in threads.iterdir():
                for pid in map(int, (thread / "children").read_bytes().split()):
                    if pid == parent.pid or pid in found:
                        raise ValueError("inconsistent fixture tree")
                    child = psutil.Process(pid)
                    if child.ppid() != node.pid:
                        raise ValueError("fixture parent changed")
                    found[pid] = child
                    pending.append(child)
    except (OSError, ValueError, psutil.Error):
        trace["sampler_fallbacks"] = trace.get("sampler_fallbacks", 0) + 1
        return parent.children(recursive=True)
    if method == "compare":
        reference = parent.children(recursive=True)
        if set(found.values()) != set(reference):
            raise RuntimeError("different fixture descendants")
    return list(found.values())


def batch(root, binary, fixture, width, trace=None, *, exclusive=False, observer=None, method="local"):
    import psutil
    jobs = []
    trace = {} if trace is None else trace
    if exclusive:
        trace["workspace"] = "exclusive"
    trace["stage"] = "launch"
    children = []
    spawn = waiting = sampling = 0.0
    start = time.perf_counter()
    try:
        for index in range(width):
            work = root / str(index)
            work.mkdir()
            source = root / f"{index}.input"
            token = secrets.token_bytes(32)
            source.write_bytes(token)
            before = time.perf_counter()
            proc = subprocess.Popen([binary, "run", "--timeout", "75000", "--ro", "/input", source,
                                     "--rw-exclusive" if exclusive else "--rw", work, "--cwd", "/work", "--", fixture],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            spawn += time.perf_counter() - before
            jobs.append((proc, work, source, token))
        launched = time.perf_counter()
        trace["stage"] = "barrier"
        rss = 0
        for proc, work, _, _ in jobs:
            before = time.perf_counter()
            while not (work / "ready").exists():
                if proc.poll() is not None:
                    raise RuntimeError((work.name, proc.returncode, proc.stderr.read(256)))
                if time.perf_counter() - start > 50:
                    raise TimeoutError(work.name)
                time.sleep(.01)
            sampled = time.perf_counter()
            waiting += sampled - before
            parent = psutil.Process(proc.pid)
            workers = descendants(parent, method, trace)
            if not workers:
                raise RuntimeError(f"no worker for {work.name}")
            children.extend(workers)
            rss += sum(p.memory_info().rss for p in [parent, *workers])
            sampling += time.perf_counter() - sampled
        if any(proc.poll() is not None for proc, *_ in jobs) or not all(c.is_running() for c in children):
            raise RuntimeError("incomplete barrier")
        if observer is not None:
            observer.start(jobs)
        ready = time.perf_counter()
        trace.update(stage="release", ready_seconds=ready-start, workers=len(children), rss_sum=rss,
                     launch_seconds=launched-start, spawn_seconds=spawn, waiting_seconds=waiting,
                     sampling_seconds=sampling, sampler=method if sys.platform == "linux" else "psutil")
        for _, work, _, _ in jobs:
            (work / "go").touch()
        released = time.perf_counter()
        if observer is not None:
            observer.released = released
            trace["release_seconds"] = released - ready
        trace["stage"] = "writeback"
        # Never add a fresh 15-second allowance for every controller.
        remaining = {work / "result": token for _, work, _, token in jobs}
        while remaining:
            for path, token in list(remaining.items()):
                try:
                    if path.read_bytes() == token:
                        if observer is not None:
                            observer.written[path.parent] = time.perf_counter()
                        del remaining[path]
                except (FileNotFoundError, PermissionError):
                    pass  # May still be open for exclusive writes on Windows.
            if not remaining or all(proc.poll() is not None for proc, *_ in jobs):
                break
            if time.perf_counter() - released >= 15:
                raise TimeoutError("writeback deadline")
            time.sleep(.005)
        trace.update(writeback_seconds=time.perf_counter()-released, stage="controller_exit")
        for proc, work, source, token in jobs:
            budget = 15 - (time.perf_counter() - released)
            if budget <= 0 and proc.poll() is None:
                raise TimeoutError("controller exit deadline")
            if observer is None:
                out, err = proc.communicate(timeout=max(.1, budget))
            else:
                out, err = observer.collect(proc, max(.1, budget))
            verify_job(proc, work, source, token, out, err)
        done = time.perf_counter()
        trace["exit_seconds"] = done - released
        if trace["exit_seconds"] > 15:
            raise TimeoutError("batch exit deadline")
        trace["stage"] = "descendants"
        _, survivors = psutil.wait_procs(children, timeout=5)
        if survivors:
            raise RuntimeError(f"surviving descendants {survivors}")
        trace.update(stage="complete", elapsed=done-start)
        return trace
    except Exception:
        trace.update(failure_seconds=time.perf_counter()-start,
                     controllers_alive=sum(p.poll() is None for p, *_ in jobs),
                     descendants_alive=sum(c.is_running() for c in children),
                     result_files=sum((w / "result").exists() for _, w, _, _ in jobs))
        # Release blocked fixtures and allow controllers to clean up their own
        # resources. Grace does not convert a missed deadline into a pass.
        for _, work, _, _ in jobs:
            (work / "go").touch(exist_ok=True)
        deadline = time.perf_counter() + 80
        while any(p.poll() is None for p, *_ in jobs) and time.perf_counter() < deadline:
            time.sleep(.1)
        trace.update(forced_cleanup=sum(p.poll() is None for p, *_ in jobs),
                     cleanup_seconds=time.perf_counter()-start)
        if (getattr(observer, "audit_late", False) and trace["stage"] == "controller_exit"
                and not trace["forced_cleanup"] and not trace["descendants_alive"]):
            # A diagnostic run may continue only after accounting for every late result.
            for proc, work, source, token in jobs:
                verify_job(proc, work, source, token, *observer.collect(proc, 5))
            _, survivors = psutil.wait_procs(children, timeout=5)
            if not survivors:
                trace["late_verified"] = len(jobs)
        raise
    finally:
        for proc, *_ in jobs:
            if proc.poll() is None:
                proc.kill()
            if observer is None or proc not in observer.readers:
                proc.communicate(timeout=5)
            else:
                proc.wait(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--knix", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--width", nargs="+", type=int, choices=[1, 8, 32, 64], default=[1, 8, 32, 64])
    parser.add_argument("--exclusive", action="store_true", help="exercise Linux --rw-exclusive mounts")
    args = parser.parse_args()
    with args.report.open("x") as report:
        for width in args.width:
            row = dict(width=width, status="FAIL")
            try:
                with tempfile.TemporaryDirectory() as tmp:
                    batch(Path(tmp), args.knix.resolve(), args.fixture.resolve(), width, row, exclusive=args.exclusive)
                row["status"] = "PASS"
            except Exception as exc:
                row["error"] = type(exc).__name__
                raise
            finally:
                print(json.dumps(row), file=report, flush=True)
                print(row, flush=True)


if __name__ == "__main__":
    main()
