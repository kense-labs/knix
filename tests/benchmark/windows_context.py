"""Compare the same Windows child processes across launcher contexts."""
import argparse
import ctypes
from ctypes import wintypes
import hashlib
import json
import msvcrt
import os
from pathlib import Path
import platform
import subprocess
import sys
import time

import psutil


def fingerprint(data):
    return hashlib.sha256(data).hexdigest()


def handles():
    kind = ctypes.WinDLL("kernel32").GetFileType
    kind.argtypes = [wintypes.HANDLE]
    kind.restype = wintypes.DWORD
    return [kind(msvcrt.get_osfhandle(i)) for i in range(3)]


def run(program, binary, env, sink):
    cmd = [binary] if program == "c" else [binary, "version", "--json"]
    start = time.perf_counter()
    with subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=sink) as p:
        try:
            line = p.stdout.readline()
            first = time.perf_counter()
            code = p.wait(timeout=30)
            end = time.perf_counter()
            error = p.stderr.read() if p.stderr else b""
            if sink != subprocess.PIPE:
                sink.seek(0)
                error = sink.read()
            valid = (code == 42 and line.strip() == b"minimal" if program == "c"
                     else code == 0 and json.loads(line)["name"] == "knix")
            if not valid or p.stdout.read() or error:
                raise ValueError("unexpected control result")
            return dict(program=program, exit=code, first=first-start, after_output=end-first)
        finally:
            if p.poll() is None:
                p.kill()
                p.wait(timeout=5)


if __name__ == "__main__":
    import tempfile
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("control", "knix", "report"):
        parser.add_argument(arg, type=Path)
    args = parser.parse_args()
    paths = {"c": args.control.resolve(), "knix": args.knix.resolve(), "python": Path(sys.executable)}
    fixed = {key: os.environ[key] for key in ("SystemRoot", "ComSpec", "TEMP", "TMP", "USERPROFILE", "WINDIR")}
    fixed["PATH"] = str(Path(fixed["SystemRoot"]) / "System32")
    parent = psutil.Process().parent()
    with args.report.open("x") as stream:
        print(json.dumps(dict(system=platform.platform(), parent=parent.name(),
                              streams=handles(), cwd=fingerprint(os.fsencode(Path.cwd())),
                              fixed=fingerprint(json.dumps(fixed, sort_keys=True).encode()),
                              sha256={k: fingerprint(p.read_bytes()) for k, p in paths.items()})),
              file=stream, flush=True)
        for mode, order in (("inherit", ("c", "knix")), ("fixed", ("knix", "c")),
                            ("file", ("c", "knix")), ("inherit", ("knix", "c"))):
            for label in order:
                with tempfile.TemporaryFile() as temp:
                    row = run(label, paths[label], None if mode == "inherit" else fixed,
                              temp if mode == "file" else subprocess.PIPE)
                print(json.dumps(dict(mode=mode, **row)), file=stream, flush=True)
