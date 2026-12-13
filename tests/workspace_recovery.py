"""Linux exclusive workspace recovery after controller death or guest timeout."""
import argparse
import ctypes
import fcntl
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time

from sqlite_recovery import PROGRAM, command, exercise


def probe(work, busy):
    fd = os.open(work, os.O_RDONLY | os.O_DIRECTORY)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if busy:
                return
            raise
        if busy:
            raise ValueError("dirty workspace unlocked")
    finally:
        os.close(fd)


def reap():
    # This standalone harness owns only the test controller and its descendants.
    end = time.monotonic() + 5
    exits = []
    while time.monotonic() < end:
        try:
            pid, status = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return exits
        if pid:
            exits.append(os.waitstatus_to_exitcode(status))
        else:
            time.sleep(.01)
    raise RuntimeError("surviving guest after controller exit")


def run(work, binary, phase, fault, mode):
    interrupt = phase == "interrupt"
    timed = interrupt and fault == "timeout"
    prefix = command(work, binary, 3000 if timed else 30000)
    prefix[prefix.index("--rw")] = "--rw-exclusive"
    argv = [*prefix, "/usr/bin/python3", "-I", "-B", "-c", PROGRAM, phase, "timeout", mode]
    start = time.monotonic()
    with subprocess.Popen(argv, cwd=work, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
        try:
            if interrupt:
                marker = work / "dirty.ready"
                while not marker.exists() or marker.read_bytes() != b"uncommitted":
                    if child.poll() is not None or time.monotonic() - start > 10:
                        raise RuntimeError("guest did not reach dirty transaction")
                    time.sleep(.01)
                probe(work, True)
                if not timed:
                    child.kill()
            out, err = child.communicate(timeout=10 if interrupt else 40)
        finally:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=5)
            exits = reap()
    elapsed = time.monotonic() - start
    expected = (124 if timed else -signal.SIGKILL) if interrupt else 0
    if (child.returncode != expected or err != (b"knix: guest timed out\n" if timed else b"")
            or (interrupt and out) or (timed and elapsed < 2.95)):
        raise RuntimeError((phase, child.returncode, err[:500], elapsed))
    if exits != ([-signal.SIGKILL] if expected == -signal.SIGKILL else []):
        raise RuntimeError(("unexpected adopted guest exits", exits))
    probe(work, False)
    return child.returncode, out.decode().strip(), elapsed, dict(
        adopted_exits=exits, locked_while_dirty=interrupt, released=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--knix", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    args = parser.parse_args()
    binary = args.knix.resolve(strict=True)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(36, 1, 0, 0, 0):  # PR_SET_CHILD_SUBREAPER
        raise OSError(ctypes.get_errno(), "cannot adopt orphaned guest")
    results = {}
    with tempfile.TemporaryDirectory() as tmp:
        for mode in ("delete", "wal"):
            cases = results[mode] = {}
            for fault in ("native", "kill", "timeout"):
                work = Path(tmp) / f"{mode}-{fault}"
                work.mkdir()
                if fault == "native":
                    cases[fault] = exercise(work, None, None, "timeout", mode)
                else:
                    cases[fault] = exercise(work, binary, binary, fault, mode, run)
                    for phase in ("create", "recover", "reopen"):
                        for key in ("stdout", "sha256"):
                            if cases[fault][phase][key] != cases["native"][phase][key]:
                                raise ValueError((mode, fault, phase, key))
    args.report.write_text(json.dumps(results, indent=2) + "\n")
    print("Exclusive lock release, guest cleanup and SQLite recovery passed")
