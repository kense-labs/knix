"""Run the O24 unmodified Ubuntu Bash workload on native Windows."""

import argparse
import hashlib
import io
import json
import os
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


def check_workloads(knix, terminal, bundle):
    grants = ["--ro", "/lib64/ld-linux-x86-64.so.2", bundle / "ld-linux-x86-64.so.2"]
    for lib in ("libc.so.6", "libtinfo.so.6"):
        for prefix in ("/lib", "/usr/lib"):
            grants.extend(["--ro", f"{prefix}/x86_64-linux-gnu/{lib}", bundle / lib])
    command = [knix, "run", "--timeout", "12000", *grants]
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("suite", type=Path, help="directory containing knix.exe and terminal-x86-64.elf")
    args = parser.parse_args()
    if os.name != "nt":
        parser.error("O24 Bash qualification requires native Windows x64")
    knix = (args.suite / "knix.exe").resolve(strict=True)
    terminal = (args.suite / "terminal-x86-64.elf").resolve(strict=True)
    with TemporaryDirectory(prefix="knix-o24-bash-") as temp:
        bundle = Path(temp)
        stage_guest(bundle)
        check_workloads(knix, terminal, bundle)


if __name__ == "__main__":
    main()
