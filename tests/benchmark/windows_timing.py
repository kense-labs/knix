"""Compare kernel process lifetime, pipe EOF and signaled handles on Windows."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes
from ctypes import wintypes
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time


def lifetime(proc):
    times = [wintypes.FILETIME() for _ in range(4)]
    get_times = ctypes.WinDLL("kernel32", use_last_error=True).GetProcessTimes
    get_times.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4
    get_times.restype = wintypes.BOOL
    if not get_times(int(proc._handle), *(ctypes.byref(t) for t in times)):
        raise ctypes.WinError(ctypes.get_last_error())
    create, exit_time, kernel, user = [(t.dwHighDateTime << 32) | t.dwLowDateTime for t in times]
    if exit_time < create:
        raise ValueError("invalid exit time")
    return dict(kernel_lifetime_ms=(exit_time-create)/10000, cpu_ms=(kernel+user)/10000)


def probe(label, program, mode):
    flags = 0 if mode == "inherit" else subprocess.CREATE_NO_WINDOW
    cmd = [program]
    if label == "knix":
        cmd.extend(["version", "--json"])
    elif label == "cmd":
        cmd.extend(["/d", "/c", "echo minimal"])
    elif label == "python":
        cmd.extend(["-I", "-S", "-c", "print('minimal', flush=True)"])
    start = time.perf_counter_ns()

    def elapsed():
        return (time.perf_counter_ns()-start)/1000000

    def read(pipe):
        line = pipe.readline()
        first = elapsed()
        rest = pipe.read()
        return first, elapsed(), line, rest

    with subprocess.Popen(cmd, creationflags=flags, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          stdin=subprocess.DEVNULL) as proc, ThreadPoolExecutor(2) as threads:
        spawn = elapsed()
        out = threads.submit(read, proc.stdout)
        err = threads.submit(read, proc.stderr)
        try:
            rc = proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()
            raise
        signaled = elapsed()
        stats = lifetime(proc)
        first, eof, line, rest = out.result()
        _, err_eof, err_line, err_rest = err.result()
        correct = (rc == 0 and json.loads(line)["name"] == "knix" if label == "knix"
                   else rc == (42 if label in ("c", "k", "msvc") else 0) and line.strip() == b"minimal")
        if not correct or rest or err_line or err_rest:
            raise ValueError((label, rc))
        return dict(program=label, mode=mode, spawn_ms=spawn, first_ms=first, stdout_eof_ms=eof,
                    stderr_eof_ms=err_eof, signaled_ms=signaled, **stats)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("control", "minimal", "knix", "report"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--msvc", type=Path)
    parser.add_argument("--rounds", type=int, choices=range(1, 21), default=3)
    args = parser.parse_args()
    programs = [("c", args.control), ("k", args.minimal), ("knix", args.knix)]
    if args.msvc:
        programs.append(("msvc", args.msvc))
    programs.extend([("cmd", Path(os.environ["SystemRoot"]) / "System32" / "cmd.exe"),
                     ("python", Path(sys.executable))])
    with args.report.open("x") as report:
        print(json.dumps({"sha256": {k: hashlib.sha256(v.read_bytes()).hexdigest()
                                     for k, v in programs}}), file=report, flush=True)
        for i in range(args.rounds):
            for j, (name, path) in enumerate(programs):
                modes = ["inherit", "no_window"]
                if (i+j) % 2:
                    modes.reverse()
                for mode in modes:
                    row = probe(name, path.resolve(), mode)
                    print(json.dumps(row), file=report, flush=True)
                    print(name, mode, *(round(row[k], 1) for k in (
                        "first_ms", "stdout_eof_ms", "signaled_ms", "kernel_lifetime_ms")), flush=True)
