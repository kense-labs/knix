"""Run the O24 unmodified Ubuntu Bash workload on native Windows."""

import argparse
import hashlib
import io
import json
import os
import platform
from pathlib import Path
import subprocess
import tarfile
from tempfile import TemporaryDirectory
from urllib.request import Request, urlopen


# Ubuntu 24.04 linux/amd64, manifest b7521181b30c566b297c6b60a0a59124213353c05552c67c76285ffef2866486.
# bash 5.2.21-2ubuntu4, libc6 2.39-0ubuntu8.12, libtinfo6 6.4+20240113-1ubuntu2.2.
LAYER = "245c91b0e5fdf53496508e0512203aedfb2d8e88a84e17c78745832cfec9fa71"
LAYER_SIZE = 29_793_821
FILES = {
    "cat": ("usr/bin/cat", "0d5c6788b9e87eb2f6672ae7dd1fb1fc9e4d13b930d988f28e4c040ff5b79c19"),
    "tr": ("usr/bin/tr", "35ee22fe3bc5387017902f243d19f5d967e74d9f682b10d1c25fe0bce2b03733"),
    "bash.elf": ("usr/bin/bash", "bc5945feb8bd26203ebfafea5ce1878bb2e32cb8fb50ab7ae395cfb1e1aaaef1"),
    "ld-linux-x86-64.so.2": ("usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
                             "5fc0940888e9d2e1a00e66d6b1a559c36364ee867683652e1074fa576952cc3f"),
    "libc.so.6": ("usr/lib/x86_64-linux-gnu/libc.so.6", "755a371e86cc9f564ab54f66140747700fb0a103f698f659f2060f707897e09a"),
    "libtinfo.so.6": ("usr/lib/x86_64-linux-gnu/libtinfo.so.6.4", "e6089d7bb95eee5b545f3770dd69095b0bca47d26701cad145af429561d16306"),
}


def stage_guest(directory):
    # Fetch directly from the publisher instead of redistributing the binaries as CI artifacts.
    auth = "https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/ubuntu:pull"
    with urlopen(auth, timeout=30) as response:
        token = json.load(response)["token"]
    request = Request(f"https://registry-1.docker.io/v2/library/ubuntu/blobs/sha256:{LAYER}")
    request.add_unredirected_header("Authorization", f"Bearer {token}")
    with urlopen(request, timeout=60) as response:
        layer = response.read(LAYER_SIZE + 1)
    if len(layer) != LAYER_SIZE or hashlib.sha256(layer).hexdigest() != LAYER:
        raise ValueError("Ubuntu layer size or SHA-256 mismatch")
    with tarfile.open(fileobj=io.BytesIO(layer), mode="r:gz") as archive:
        for name, (member_name, digest) in FILES.items():
            member = archive.getmember(member_name)
            if not member.isfile():
                raise ValueError(f"Expected a regular file: {member_name}")
            with archive.extractfile(member) as source:
                data = source.read()
            if hashlib.sha256(data).hexdigest() != digest:
                raise ValueError(f"SHA-256 mismatch: {member_name}")
            (directory / name).write_bytes(data)
            print(f"O24 guest file {name}: sha256:{digest}", flush=True)


def bash_command(knix, bundle, live=False):
    grants = ["--ro", "/lib64/ld-linux-x86-64.so.2", bundle / "ld-linux-x86-64.so.2"]
    for lib in ("libc.so.6", "libtinfo.so.6"):
        for prefix in ("/lib", "/usr/lib"):
            grants.extend(["--ro", f"{prefix}/x86_64-linux-gnu/{lib}", bundle / lib])
    options = ["--tty"] if live else ["--timeout", "12000"]
    return [knix, "run", *options, *grants]


def check_workloads(knix, terminal, bundle):
    command = bash_command(knix, bundle)
    bash = bundle / "bash.elf"
    cases = (
        ("dynamic Bash", ["--", bash, "--noprofile", "--norc", "-c",
                          "printf '%s %s\\n' KNIX_BASH dynamic; exit 42"], b"KNIX_BASH dynamic"),
        ("Bash PTY job control", ["--ro", "/bash", bash, "--", terminal, "bash"], b"KNIX_TTY_JOB_PASSED"),
        ("Bash PTY Readline", ["--ro", "/bash", bash, "--", terminal, "bash", "readline"], b"KNIX_READLINE_PASSED"),
    )
    for name, args, marker in cases:
        result = subprocess.run([*command, *args], capture_output=True, timeout=25)
        if result.returncode != 42 or result.stderr or marker not in result.stdout.splitlines():
            raise RuntimeError(f"{name}: exit={result.returncode}, expected exit 42 and line {marker!r}; "
                               f"stdout={result.stdout[:4096]!r}, stderr={result.stderr[:4096]!r}")
        print(f"O24 Windows {name} passed", flush=True)


def pipeline(knix, bundle, root):
    expected = b"KNIX ONE\nTWO 42\n"
    command = bash_command(knix, bundle) + [
        "--ro", "/bin/cat", bundle / "cat", "--ro", "/bin/tr", bundle / "tr",
        "--rw", root, "--", bundle / "bash.elf", "--noprofile", "--norc", "-c",
    ]
    (root / "input").write_bytes(b"Knix one\ntwo 42\n")
    cases = (
        ("set -e -o pipefail; /bin/cat /work/input | /bin/tr a-z A-Z > /work/output; "
         "/bin/cat /work/output; (exit 37)", 37),
        ("/bin/cat /work/output", 0),
    )
    for script, status in cases:
        result = subprocess.run([*command, script], capture_output=True, timeout=30)
        if (result.returncode, result.stdout, result.stderr) != (status, expected, b""):
            raise RuntimeError(f"{script}: {result.returncode} {result.stdout[:512]!r} {result.stderr[:512]!r}")
        if (root / "output").read_bytes() != expected:
            raise RuntimeError("workspace bytes differ")
    if sorted(p.name for p in root.iterdir()) != ["input", "output"]:
        raise RuntimeError("unexpected files after Bash exit")
    for name in ("input", "output"):
        (root / name).unlink()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("suite", type=Path, help="directory containing knix and Windows PTY fixture")
    parser.add_argument("--live", action="store_true", help="open interactive Windows host console")
    args = parser.parse_args()
    if args.live and (os.name != "nt" or not os.isatty(0) or not os.isatty(1)):
        parser.error("--live requires an interactive Windows console")
    if platform.machine().lower() not in ("amd64", "x86_64") or platform.system() not in ("Windows", "Linux"):
        parser.error("requires x86-64 Windows or Linux")
    knix = (args.suite / ("knix.exe" if os.name == "nt" else "knix")).resolve(strict=True)
    with TemporaryDirectory(prefix="knix-o24-bash-") as temp:
        bundle = Path(temp)
        stage_guest(bundle)
        if args.live:
            command = bash_command(knix, bundle, live=True)
            subprocess.run([*command, "--", bundle / "bash.elf",
                            "--noprofile", "--norc", "-i"], check=True)
            return
        if os.name == "nt":
            terminal = (args.suite / "terminal-x86-64.elf").resolve(strict=True)
            check_workloads(knix, terminal, bundle)
        for attempt in range(1, 11):
            with TemporaryDirectory(prefix="knix-o29-") as work:
                pipeline(knix, bundle, Path(work))
            print(f"O29 Bash pipeline and reopen passed ({attempt}/10)", flush=True)


if __name__ == "__main__":
    main()
