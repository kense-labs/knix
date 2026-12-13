"""Compare controller thread and process completion for the same guest batch."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as c
from ctypes.wintypes import BOOL, DWORD, HANDLE, FILETIME
import hashlib
import json
from pathlib import Path
import platform
import struct
import subprocess
import sys
import threading
import tempfile
import time

import psutil

sys.path.insert(0, str(Path(__file__).resolve().parent))
from windows_phases import Observer, batch


class Clock:
    def __init__(self):
        api = c.WinDLL("kernel32", use_last_error=True)
        def bind(name, result, *args):
            fn = getattr(api, name)
            fn.argtypes, fn.restype = args, result
            return fn
        self.open = bind("OpenThread", HANDLE, DWORD, BOOL, DWORD)
        self.close = bind("CloseHandle", BOOL, HANDLE)
        self.identifier = bind("GetThreadId", DWORD, HANDLE)
        self.owner = bind("GetProcessIdOfThread", DWORD, HANDLE)
        self.wait = bind("WaitForSingleObject", DWORD, HANDLE, DWORD)
        self.thread = bind("GetThreadTimes", BOOL, HANDLE, *([c.POINTER(FILETIME)] * 4))
        self.process = bind("GetProcessTimes", BOOL, HANDLE, *([c.POINTER(FILETIME)] * 4))
        self.exit_code = bind("GetExitCodeThread", BOOL, HANDLE, c.POINTER(DWORD))

    def times(self, fn, handle):
        fields = [FILETIME() for _ in range(4)]
        if not fn(handle, *[c.byref(field) for field in fields]):
            raise c.WinError(c.get_last_error())
        return [(x.dwHighDateTime << 32) | x.dwLowDateTime for x in fields]

    def at_barrier(self, proc):
        handles = []
        try:
            for thread in psutil.Process(proc.pid).threads():
                # SYNCHRONIZE and THREAD_QUERY_LIMITED_INFORMATION only.
                handle = self.open(0x100000 | 0x0800, False, thread.id)
                if not handle:
                    raise c.WinError(c.get_last_error())
                handles.append(handle)
                if self.owner(handle) != proc.pid or proc.poll() is not None:
                    raise ValueError("controller thread changed owner")
            ordered = sorted(handles, key=lambda h: self.times(self.thread, h)[0])
            if not ordered or any(self.wait(h, 0) != 258 for h in ordered):
                raise ValueError("controller thread not live at barrier")
            handles.clear()
            return ordered
        finally:
            for handle in handles:
                self.close(handle)


class StateSampler:
    """Serialize one read-only helper across concurrent marker observations."""
    def __init__(self):
        self.lock = threading.Lock()
        self.helper = subprocess.Popen(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-File",
             str(Path(__file__).with_name("windows_marker_state.ps1"))],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        if self.helper.stdout.readline().strip() != "ready":
            self.close()
            raise RuntimeError("state observer did not start")

    def close(self):
        self.helper.stdin.close()
        try:
            self.helper.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.helper.kill()
            self.helper.wait()
        self.helper.stdout.close()
        if self.helper.returncode:
            raise RuntimeError("state observer failed")

    def sample(self, clock, proc, handle, received):
        states = []
        for offset in (.75, 5, 15.1):
            delay = max(0, received + offset - time.perf_counter())
            rc = clock.wait(handle, int(delay * 1000) + 1)
            if rc == 0:
                break
            if rc != 258:
                raise RuntimeError("thread observation failed")
            with self.lock:
                if clock.wait(handle, 0) == 0:
                    break
                start = time.perf_counter() - received
                tid = clock.identifier(handle)
                if not tid or clock.owner(handle) != proc.pid:
                    raise ValueError("lost thread identity")
                self.helper.stdin.write(f"{proc.pid} {tid}\n")
                self.helper.stdin.flush()
                reply = self.helper.stdout.readline().strip()
                end = time.perf_counter() - received
                rc = clock.wait(handle, 0)
                if rc == 0:
                    break
                if rc != 258 or reply == "missing":
                    raise RuntimeError("cannot observe live thread")
                count, state, reason = reply.split()
                states.append(dict(start=start, end=end, threads=int(count), state=state, reason=reason))
        return states


class ThreadObserver(Observer):
    def __init__(self, pool, marker, sampler, timeline=False):
        self.timeline = timeline
        self.sampler = sampler
        self.marker = marker
        super().__init__(pool)
        self.clock = Clock()
        self.tracked = {}

    def start(self, jobs):
        for proc, *_ in jobs:
            self.tracked[proc] = self.clock.at_barrier(proc)
        super().start(jobs)

    def close(self):
        for handles in self.tracked.values():
            for handle in handles:
                self.clock.close(handle)

    def observe(self, proc, n):
        handles = self.tracked[proc]
        handle, count = handles[0], len(handles)
        if self.timeline:
            tid = self.clock.identifier(handle)
            if not tid or self.clock.owner(handle) != proc.pid:
                raise ValueError("lost timeline thread identity")
        with proc.stdout, proc.stderr:
            token = proc.stdout.read(n)
            relay = time.perf_counter()
            if self.marker:
                raw = proc.stderr.read(8)
                received = time.perf_counter()
                if len(raw) != 8:
                    raise ValueError("missing exit timestamp")
                marker = int.from_bytes(raw, "little")
                if self.marker in ("paired", "deferred"):
                    raw = proc.stderr.read(8)
                    if len(raw) != 8:
                        raise ValueError("missing detach timestamp")
                    detach = int.from_bytes(raw, "little")
                    if self.marker == "deferred":
                        start, stop, freq, k0, u0, k1, u1 = struct.unpack("<7Q", proc.stderr.read(56))
                        if not (start <= stop and freq and k0 <= k1 and u0 <= u1):
                            raise ValueError("invalid deferred interval")
            if self.sampler:
                probe = self.pool.submit(self.sampler.sample, self.clock, proc, handle, received)
            if self.clock.wait(handle, 100000) != 0:
                raise RuntimeError("thread wait failed")
            ended = time.perf_counter()
            proc.wait()
            exited = time.perf_counter()
            code = DWORD()
            if not self.clock.exit_code(handle, c.byref(code)):
                raise c.WinError(c.get_last_error())
            pc, pe, pk, pu = self.clock.times(self.clock.process, int(proc._handle))
            tc, te, tk, tu = self.clock.times(self.clock.thread, handle)
            others = []
            for other in handles[1:]:
                signal = self.clock.wait(other, 0)
                if signal == 258:  # WAIT_TIMEOUT. Retain the process observation above.
                    signal = self.clock.wait(other, 1000)
                    lag = time.perf_counter() - exited
                else:
                    lag = 0
                if signal != 0:
                    raise RuntimeError(f"peer thread signal failed: {signal}")
                created, finished, kernel, user = self.clock.times(self.clock.thread, other)
                others.append(dict(signal_lag=lag, creation_gap_us=(created-pc)/10, exit_gap_us=(pe-finished)/10,
                                   thread_us=(finished-created)/10, cpu_us=(kernel+user)/10))
            extra = dict(other_threads=others, barrier_threads=count, thread_exit=code.value, thread_after_relay=ended-relay,
                         process_after_thread=exited-ended, creation_gap_us=(tc-pc)/10,
                         exit_gap_us=(pe-te)/10, process_us=(pe-pc)/10, thread_us=(te-tc)/10,
                         thread_cpu_us=(tk+tu)/10, process_cpu_us=(pk+pu)/10)
            if self.marker:
                if not tc <= marker <= te <= pe:
                    raise ValueError("invalid exit timestamp")
                extra.update(marker_after_relay=received-relay, marker_to_exit_us=(pe-marker)/10,
                             marker_from_creation_us=(marker-pc)/10)
                if self.marker in ("paired", "deferred"):
                    if not marker <= detach <= te:
                        raise ValueError("invalid detach timestamp")
                    extra.update(marker_to_detach_us=(detach-marker)/10, detach_to_exit_us=(pe-detach)/10)
            if self.marker == "deferred":
                extra.update(interval_ticks=stop-start, frequency_hz=freq, kernel_ticks=k1-k0, user_ticks=u1-u0)
                if self.timeline:
                    extra["local_timeline"] = dict(pid=proc.pid, tid=tid, process_start=pc, process_end=pe,
                                                   thread_start=tc, thread_end=te, marker=marker, detach=detach,
                                                   qpc_start=start, qpc_end=stop)
            if self.sampler:
                extra["states"] = probe.result()
            return token + proc.stdout.read(), proc.stderr.read(), relay, exited, extra


def measure(binary, fixture, width, stream, marker=False, sampler=None, *, timeline=False):
    row = dict(width=width, status="FAIL")
    with ThreadPoolExecutor(width * (2 if sampler else 1)) as pool:
        observer = ThreadObserver(pool, marker, sampler, timeline)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                batch(Path(tmp), binary, fixture, width, row, observer=observer)
            row["status"] = "PASS"
        except Exception as exc:
            row["error"] = type(exc).__name__
        finally:
            try:
                row["samples"] = observer.samples()
            except Exception as exc:
                print("Observation failed", repr(exc), flush=True)
                row.update(status="FAIL", observation_error=type(exc).__name__)
            finally:
                pool.shutdown(wait=True)
                observer.close()
            print(json.dumps(row), file=stream, flush=True)
            print(width, row["status"], row.get("stage"), row.get("error"), flush=True)
    return row["status"] == "PASS"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("binary", "fixture", "report"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--exit-marker", action="store_true",
                        help="expect a diagnostic FILETIME from the separate exit probe")
    parser.add_argument("--sample-states", action="store_true")
    parser.add_argument("--paired", action="store_true", help="expect both _Exit and detach timestamps")
    parser.add_argument("--deferred", action="store_true", help="read one combined detach record")
    parser.add_argument("--local-timeline", action="store_true",
                        help="keep test PID, TID, FILETIME and QPC on the host for event alignment")
    args = parser.parse_args()
    if args.local_timeline and not args.deferred:
        parser.error("--local-timeline requires --deferred")
    if args.deferred and (args.exit_marker or args.sample_states or args.paired):
        parser.error("--deferred requires a separate run")
    protocol = "deferred" if args.deferred else "paired" if args.paired else args.exit_marker
    if args.paired and (args.exit_marker or args.sample_states):
        parser.error("--paired requires a separate two-marker run")
    if args.sample_states and not args.exit_marker:
        parser.error("state sampling requires --exit-marker")
    if sys.platform != "win32":
        parser.error("Windows only")
    binary, fixture = args.binary.resolve(strict=True), args.fixture.resolve(strict=True)
    with args.report.open("x") as stream:
        print(json.dumps(dict(system=platform.platform(), rounds=3,
                              controller=hashlib.sha256(binary.read_bytes()).hexdigest(),
                              fixture=hashlib.sha256(fixture.read_bytes()).hexdigest())),
              file=stream, flush=True)
        sampler = StateSampler() if args.sample_states else None
        try:
            for _ in range(3):
                for width in (1, 8, 32, 64):
                    if not measure(binary, fixture, width, stream, protocol, sampler, timeline=args.local_timeline):
                        raise SystemExit(1)
        finally:
            if sampler:
                sampler.close()
