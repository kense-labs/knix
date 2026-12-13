"""Compare _Exit and ExitProcess in one Windows executable with no guest."""
import hashlib
import json
from pathlib import Path
import platform
import struct
import subprocess
import sys
import time


def measure(exe, mode):
    start = time.perf_counter()
    p = subprocess.run([exe, mode], stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
    elapsed = time.perf_counter() - start
    if p.returncode != 42 or p.stdout != b"minimal\n" or len(p.stderr) != 16:
        raise ValueError("control result or timestamp missing")
    before, detach = struct.unpack("<QQ", p.stderr)
    if detach < before:
        raise ValueError("clock reversed")
    return dict(mode=mode, elapsed=elapsed, interval_us=(detach-before)/10, exit=p.returncode)


if __name__ == "__main__":
    root = Path(__file__).resolve().parent
    exe = root / "exit_api.exe"
    with Path(sys.argv[1]).open("x") as stream:
        hashes = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                  for p in (exe, root / "exit_api.c", Path(__file__))}
        print(json.dumps(dict(system=platform.platform(), sha256=hashes)), file=stream, flush=True)
        for mode in ("crt", "api", "api", "crt") * 3:
            row = measure(exe, mode)
            print(json.dumps(row), file=stream, flush=True)
            print(mode, row["interval_us"], flush=True)
