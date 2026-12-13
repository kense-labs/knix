"""Sample Windows wait chains only for the main thread of our own controls."""
import argparse
import ctypes as c
from ctypes.wintypes import BOOL, DWORD, HANDLE
import hashlib
import json
from pathlib import Path
import platform
import subprocess
import sys
import time

import psutil


class Node(c.Structure):
    # WAITCHAIN_NODE_INFO on Win64. Never publish lock names or system IDs.
    _fields_ = [("kind", DWORD), ("status", DWORD), ("payload", c.c_ulonglong * 34)]


def chain(pid, tid):
    if c.sizeof(Node) != 280:
        raise ValueError("unexpected WCT layout")
    api = c.WinDLL("advapi32", use_last_error=True)
    api.OpenThreadWaitChainSession.argtypes = [DWORD, c.c_void_p]
    api.OpenThreadWaitChainSession.restype = HANDLE
    api.GetThreadWaitChain.argtypes = [HANDLE, c.c_size_t, DWORD, DWORD, c.POINTER(DWORD),
                                       c.POINTER(Node), c.POINTER(BOOL)]
    api.GetThreadWaitChain.restype = BOOL
    api.CloseThreadWaitChainSession.argtypes = [HANDLE]
    api.CloseThreadWaitChainSession.restype = None
    session = api.OpenThreadWaitChainSession(0, None)
    if not session:
        raise c.WinError(c.get_last_error())
    try:
        count, cycle = DWORD(16), BOOL()
        nodes = (Node * count.value)()
        if not api.GetThreadWaitChain(session, 0, 0, tid, c.byref(count), nodes, c.byref(cycle)):
            return dict(error=c.get_last_error())
        if not 0 < count.value <= len(nodes) or nodes[0].kind != 8 or nodes[0].payload[0] != (tid << 32 | pid):
            raise ValueError("wrong wait chain root")
        return dict(cycle=bool(cycle), nodes=[[n.kind, n.status] for n in nodes[:count.value]])
    finally:
        api.CloseThreadWaitChainSession(session)


CONTROL = """
import ctypes, threading, time
thread = threading.Thread(target=time.sleep, args=(1.8,))
thread.start()
k = ctypes.WinDLL('kernel32')
k.OpenThread.restype = ctypes.c_void_p
handle = ctypes.c_void_p(k.OpenThread(0x100000, False, thread.native_id))
if not handle:
    raise RuntimeError('thread handle')
print(threading.get_native_id(), flush=True)
if k.WaitForSingleObject(handle, 5000) != 0:
    raise RuntimeError('wait failed')
k.CloseHandle(handle)
thread.join()
"""


def measure(label, program):
    extra = {"wait": ["-I", "-S", "-c", CONTROL], "knix": ["version", "--json"], "c": []}
    with subprocess.Popen([program, *extra[label]], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as proc:
        try:
            line = proc.stdout.readline()
            start = time.perf_counter()
            samples = []
            for when in (.1, .6, 1.2):
                try:
                    proc.wait(timeout=max(0, start + when - time.perf_counter()))
                    break
                except subprocess.TimeoutExpired:
                    pass
                threads = psutil.Process(proc.pid).threads()
                if label == "wait":
                    tid = int(line)
                else:
                    thread, = threads
                    tid = thread.id
                if tid not in {t.id for t in threads}:
                    raise ValueError("missing test thread")
                row = chain(proc.pid, tid)
                samples.append(dict(seconds=time.perf_counter()-start, **row))
            code = proc.wait(timeout=30)
            elapsed = time.perf_counter()-start
            if (code != (42 if label == "c" else 0) or proc.stdout.read() or proc.stderr.read()
                    or label == "c" and line.strip() != b"minimal"
                    or label == "knix" and json.loads(line)["name"] != "knix"):
                raise ValueError("unexpected process result")
            return dict(program=label, exit=code, elapsed=elapsed, samples=samples)
        finally:
            if proc.poll() is None:
                proc.kill()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("control", "knix", "report"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    paths = {"c": args.control.resolve(), "knix": args.knix.resolve(), "wait": Path(sys.executable)}
    with args.report.open("x") as out:
        print(json.dumps(dict(system=platform.platform(),
                              sha256={k: hashlib.sha256(p.read_bytes()).hexdigest() for k, p in paths.items()})),
              file=out, flush=True)
        for label in ("wait", "c", "knix", "knix", "c", "c", "knix"):
            row = measure(label, paths[label])
            print(json.dumps(row), file=out, flush=True)
            print(label, row["elapsed"], row["samples"][:1], flush=True)
