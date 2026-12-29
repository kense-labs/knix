"""Regression checks outside the 70 application cases. Use trusted static Linux fixtures."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import subprocess
import tempfile

from native_x64_host import identify


EXPECTED = {
    "code_replace": b"code replacement ok\n",
    "fork_futex": b"fork shared futex ok\n",
    "threads": b"threads fork shared ok\n",
    "process_signal": b"guest process signals ok\n",
    "signal_fd": b"blocked signal fd ok\n",
    "interval": b"signal return and guest timer ok\n",
    "loopback": b"tcp4 ok\nudp4 ok\ntcp6 ok\nudp6 ok\n",
    "unix_msg": b"unix channel messages ok\n",
    "sync-range": b"sync range ok\n",
}


def check(args, name, expected, work):
    elf = (args.fixtures / (name + ".elf")).resolve()
    row = {"test": name, "passed": False}
    try:
        row["sha256"] = hashlib.sha256(elf.read_bytes()).hexdigest()
        cmd = [elf]
        if args.knix:
            cmd = [args.knix.resolve(), "run", "--timeout", "15000", "--max-procs", "2"]
            if name in {"loopback", "unix_msg"}:
                cmd.extend(["--net", "loopback"])
            if name == "sync-range":
                cmd.extend(["--rw-dir", "/work", work, "--cwd", "/work"])
            cmd.extend(["--", elf])
        result = subprocess.run(cmd, cwd=work, capture_output=True, timeout=35)
        row["rc"] = result.returncode
        if name == "sync-range" and result.returncode == 0:
            row["host_readback"] = (work / "range.bin").read_bytes() == b"keep-42"
        row["passed"] = (result.returncode == 0 and result.stdout == expected
                         and not result.stderr and row.get("host_readback", True))
        if not row["passed"]:
            row.update(stdout=repr(result.stdout[:300]), stderr=repr(result.stderr[:300]))
    except (OSError, subprocess.TimeoutExpired) as error:
        row["error"] = str(error)
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--native", action="store_true")
    mode.add_argument("--knix", type=Path)
    parser.add_argument("--fixtures", type=Path, required=True)
    args = parser.parse_args()
    if args.native and platform.system() != "Linux":
        parser.error("--native needs Linux")
    info = identify(args.knix)
    info.update(host=platform.system(), backend="native" if args.native else "knix")
    failed = False
    for name, expected in EXPECTED.items():
        with tempfile.TemporaryDirectory() as temp:
            row = check(args, name, expected, Path(temp).resolve())
        print(json.dumps(dict(info, **row)), flush=True)
        failed |= not row["passed"]
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
