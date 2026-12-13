"""Observe only our own short-lived test processes after their first output."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import subprocess
import sys
import time

import psutil


def measure(label, executable, observe=False):
    if not observe:
        return timed(label, executable, None)
    with subprocess.Popen(["powershell.exe", "-NoProfile", "-NonInteractive", "-File",
                           Path(__file__).with_name("windows_observe.ps1"), executable],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as observer:
        try:
            if observer.stdout.readline().strip() != b"ready":
                raise RuntimeError("observer not ready")
            return timed(label, executable, observer)
        finally:
            if observer.poll() is None:
                observer.kill()


def timed(label, executable, observer):
    cmd = [executable, "version", "--json"] if label == "knix" else [executable]
    with subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
        try:
            child = psutil.Process(proc.pid)
            line = proc.stdout.readline()
            first = time.perf_counter()
            if observer is not None:
                observer.stdin.write(f"{proc.pid}\n".encode())
                observer.stdin.flush()
            samples = []
            for target in (.05, .25, .5, 1, 1.5, 2, 3, 5, 10, 15):
                try:
                    proc.wait(timeout=max(0, first + target - time.perf_counter()))
                    break
                except subprocess.TimeoutExpired:
                    pass
                row = dict(seconds=time.perf_counter()-first)
                try:
                    row["threads"] = child.num_threads()
                    row["reported_threads"] = len(child.threads())
                except (psutil.NoSuchProcess, psutil.AccessDenied) as exc:
                    row["error"] = type(exc).__name__
                row["signaled"] = proc.poll() is not None
                samples.append(row)
            code = proc.wait(timeout=20)
            elapsed = time.perf_counter()-first
            rest, err = proc.communicate(timeout=3)
            valid = (code == 0 and json.loads(line)["name"] == "knix" if label == "knix"
                     else code == 42 and line.strip() == b"minimal")
            if not valid or rest or err:
                raise ValueError("wrong control output")
            result = dict(program=label, samples=samples, elapsed=elapsed, exit=code)
            if observer is not None:
                data, errors = observer.communicate(timeout=20)
                result["observation_exit"] = observer.returncode
                result["wait_states"] = [json.loads(s) for s in data.splitlines()]
            return result
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("control", "knix", "report"):
        parser.add_argument(arg, type=Path)
    parser.add_argument("--observe", action="store_true")
    args = parser.parse_args()
    if sys.platform != "win32":
        parser.error("Windows only")
    programs = {"c": args.control.resolve(), "knix": args.knix.resolve()}
    with args.report.open("x") as report:
        print(json.dumps(dict(system=platform.platform(), psutil=psutil.__version__,
                              sha256={k: hashlib.sha256(p.read_bytes()).hexdigest() for k, p in programs.items()})),
              file=report, flush=True)
        for label in ("c", "knix", "knix", "c", "c", "knix"):
            row = measure(label, programs[label], args.observe)
            print(json.dumps(row), file=report, flush=True)
            print(label, row["elapsed"], len(row["samples"]), flush=True)
