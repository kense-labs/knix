"""Measure per-program latency with identical ELF, argv, environment and read-only mounts.

Each sample includes starting the CLI or sending a complete KNIXW1 request,
reading the output and obtaining exit status. Check the real output even for
warmups. Worker handshake time is reported separately. Rotate executables to
exercise image changes in the same persistent worker.
"""
import argparse
import json
import math
import os
from pathlib import Path
import platform
import struct
import subprocess
import tempfile
import time
from types import SimpleNamespace

from native_x64_e2e import cases, digest
from windows_worker_isolation_e2e import enc_list, enc_span, read_exact


def request(image, argv, mounts):
    body = (struct.pack(">8I", 0, 0, 0, 10000, 0, 0, 0, 0)
            + enc_span(os.fsencode(image)) + enc_span(b"") * 6
            + enc_list(list(map(os.fsencode, argv))) + enc_list([b"LC_ALL=C"])
            + enc_list(list(map(os.fsencode, mounts))) + enc_list([]))
    return struct.pack(">I", len(body)) + body


def exchange(proc, payload):
    proc.stdin.write(payload)
    proc.stdin.flush()
    size, = struct.unpack(">I", read_exact(proc.stdout, 4))
    if not 12 <= size <= 1 << 20:
        raise ValueError(f"invalid worker reply length {size}")
    data = read_exact(proc.stdout, size)
    rc, n = struct.unpack_from(">iI", data)
    m, = struct.unpack_from(">I", data, 8 + n)
    if size != 12 + n + m:
        raise ValueError("invalid stdout/stderr lengths")
    return rc, data[8:8+n], data[12+n:]


def run(args, work):
    data = work / "msg"
    data.write_bytes(b"hello\nworld\n")
    config = SimpleNamespace(native=False, fixtures=None, rootfs=args.rootfs, apps=False)
    mounts = ["/lib64", args.rootfs / "lib64", "/lib", args.rootfs / "usr/lib", "/data", work]
    common = [args.knix, "run", "--timeout", "10000", "--env", "LC_ALL=C"]
    for i in range(0, len(mounts), 2):
        common += ["--ro-dir", *mounts[i:i+2]]
    programs = []
    for name, image, params, rc, out, _ in cases(config, data):
        params = ["/data/msg" if p == "/msg" else p for p in params]
        argv = [image, *params]
        programs.append((name, common + ["--", *argv], request(image, argv, mounts),
                         (rc, out.replace(b"/msg", b"/data/msg"), b"")))
    samples = {name: [] for name, *_ in programs}
    startup = None
    worker = None
    try:
        if args.mode == "worker":
            t = time.perf_counter_ns()
            worker = subprocess.Popen([args.knix, "worker"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            if worker.stdout.readline() != b"KNIXW1\n":
                raise RuntimeError("KNIXW1 worker unavailable")
            startup = round((time.perf_counter_ns() - t) / 1e6, 3)
        for i in range(-args.warmups, args.repeat):
            for name, cmd, payload, wanted in programs:
                begin = time.perf_counter_ns()
                if worker is not None:
                    got = exchange(worker, payload)
                else:
                    p = subprocess.run(cmd, capture_output=True, timeout=60)
                    got = p.returncode, p.stdout, p.stderr
                ms = round((time.perf_counter_ns() - begin) / 1e6, 3)
                if got != wanted:
                    raise RuntimeError(f"{name} trial {i}: {got!r} != {wanted!r}")
                if i >= 0:
                    samples[name].append(ms)
            print(json.dumps(dict(round=i, mode=args.mode, latest_ms={k:v[-1] for k,v in samples.items() if v})), flush=True)
    finally:
        if worker is not None:
            worker.stdin.close()
            try:
                worker.wait(timeout=30)
            except subprocess.TimeoutExpired:
                worker.kill()
                worker.wait()
                raise
            if worker.returncode:
                raise RuntimeError(f"worker exited with {worker.returncode}")
    limit = 20 if args.mode == "worker" else 250
    values = {name: sorted(ms)[math.ceil(len(ms)*.95)-1] for name, ms in samples.items()}
    passed = args.repeat >= 20 and all(x <= limit for x in values.values())
    print(json.dumps(dict(host=platform.system(), mode=args.mode, knix_sha256=digest(args.knix),
                          startup_ms=startup, warmups=args.warmups, repeat=args.repeat,
                          limit_ms=limit, p95_ms=values, passed=passed)), flush=True)
    return 0 if passed else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=["worker", "standalone"], required=True)
    parser.add_argument("--knix", type=Path, required=True)
    parser.add_argument("--rootfs", type=Path, required=True)
    parser.add_argument("--repeat", type=int, default=20)
    parser.add_argument("--warmups", type=int, default=1)
    options = parser.parse_args()
    if options.repeat < 1 or options.warmups < 0:
        parser.error("repeat must be positive and warmups nonnegative")
    options.knix = options.knix.resolve()
    options.rootfs = options.rootfs.resolve()
    with tempfile.TemporaryDirectory() as tmp:
        raise SystemExit(run(options, Path(tmp)))
