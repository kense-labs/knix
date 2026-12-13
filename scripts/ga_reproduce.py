"""Recompile and repackage a Linux x64 candidate in a fresh tree. Never modifies system tools."""
import argparse
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile

from delivery import encode, inspect_payload, sha
from rebuild import ROOT, checksum, rebuild

# Ubuntu 24.04 amd64 archives, verified against the package index.
GCC = "13.3.0-6ubuntu2~24.04.2"
DEBS = {
    "gcc-13-x86-64-linux-gnu": "473138991ceb188c8e2c8f474221d8c60401ea2875a8765847163958b64da60e",
    "cpp-13-x86-64-linux-gnu": "49ed57cca1eec0b6225f97102a2f2de11f2c634357918d8a1c10e8a999fb2cd0",
    "libgcc-13-dev": "577669ab6c521d0b874575d0a680b716cbc8bbdcd03840551c61fe249a4b7b4c",
}


def gcc_path(debs, root):
    for name, expected in DEBS.items():
        archive = debs / f"{name}_{GCC}_amd64.deb"
        if checksum(archive) != expected:
            raise ValueError("unexpected compiler archive " + name)
        subprocess.run(["dpkg-deb", "-x", archive, root], check=True)
    tools = root / "usr/bin"
    for name in ("cc", "gcc", "x86_64-linux-gnu-gcc"):
        (tools / name).symlink_to("x86_64-linux-gnu-gcc-13")
    return str(tools)


def validate(record, binding, original):
    expected = dict(schema=1, target="linux-x64", binding=binding, dirty=original["dirty"],
                    source_sha256=original["source_sha256"], tools=original["tools"],
                    rebuilt_sha256=binding["rebuild_sha256"], repacked_sha256=binding["zip_sha256"],
                    sbom_sha256=original["sbom_sha256"], status="BYTE_IDENTICAL")
    if record.get("compiler_archives"):
        expected["compiler_archives"] = DEBS
        if GCC not in original["tools"]["cc"]["version"]:
            raise ValueError("unexpected GCC version")
    if encode(record) != encode(expected):
        raise ValueError("package reproduction mismatch")


def reproduce(package, commit, development, scratch, debs):
    archive, = package.glob("*.zip")
    raw = (package / "rebuild.json").read_bytes()
    candidate = archive.read_bytes()
    binding, inventory = inspect_payload(candidate, raw, "linux-x64", commit, development)
    if (package / "dependencies.json").read_bytes() != encode(inventory):
        raise ValueError("dependency inventory mismatch")
    if subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip() != commit:
        raise ValueError("checkout differs from candidate")
    work = scratch / "source"
    saved = os.environ.copy()
    try:
        for key in ("REALGCC", "GCC_EXEC_PREFIX", "COMPILER_PATH", "LIBRARY_PATH", "CPATH",
                    "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH", "OBJC_INCLUDE_PATH"):
            os.environ.pop(key, None)
        if debs:
            os.environ["PATH"] = gcc_path(debs, scratch / "gcc") + os.pathsep + saved["PATH"]
        actual = rebuild(archive, work, None, None)
    finally:
        os.environ.clear()
        os.environ.update(saved)
    if encode(actual) != raw:
        raise ValueError("rebuild metadata or toolchain mismatch")
    staging = scratch / "packages"
    subprocess.run([sys.executable, ROOT / "scripts/package.py", work / "build",
                    "--sample", work / "build/example.elf", "--target", "linux-x64",
                    "--output", staging], cwd=ROOT, check=True)
    repacked, = staging.glob("*.zip")
    if repacked.read_bytes() != candidate or archive.read_bytes() != candidate:
        raise ValueError("repacked ZIP differs from original")
    report = dict(schema=1, target=actual["target"], binding=binding, dirty=actual["dirty"],
                  tools=actual["tools"], source_sha256=actual["source_sha256"],
                  rebuilt_sha256=sha(encode(actual)), repacked_sha256=checksum(repacked),
                  sbom_sha256=actual["sbom_sha256"], status="BYTE_IDENTICAL")
    if debs:
        report["compiler_archives"] = DEBS
    validate(report, binding, actual)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path)
    parser.add_argument("report", type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--development", action="store_true")
    parser.add_argument("--gcc-debs", type=Path, help="offline directory containing the three pinned archives")
    args = parser.parse_args()
    if platform.system() != "Linux" or platform.machine() != "x86_64" or os.getuid() == 0:
        parser.error("run as an unprivileged Linux x86-64 builder")
    with tempfile.TemporaryDirectory() as tmp:
        result = reproduce(args.package, args.commit, args.development, Path(tmp), args.gcc_debs)
    with args.report.open("xb") as stream:
        stream.write(encode(result))
    print(result["status"], result["repacked_sha256"])
