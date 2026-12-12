"""Stage only the selected native binaries and a project-owned ELF example."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("source", type=Path)
parser.add_argument("--sample", type=Path)
parser.add_argument("--target", choices=("windows-x64", "linux-x64", "linux-arm64", "macos-arm64"),
                    required=True)
args = parser.parse_args()
target = args.target
commit = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
version = f"rc-{commit[:12]}"
name = f"knix-{target}-{version}"
output = Path("build/packages")
output.mkdir(exist_ok=True, parents=True)
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    binaries = ["knix.exe" if target.startswith("windows") else "knix"]
    if target.startswith("linux"):
        binaries.append("knix-bootstrap")
    for file in binaries:
        shutil.copy2(args.source / file, root / file)
    if target.startswith("macos"):
        # A small x86-64 ELF for inspect. No cross compiler needed on macOS.
        code = bytes.fromhex("bf2a000000b83c0000000f05")
        header = b"\x7fELF\x02\x01\x01" + bytes(9)
        header += struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, 0x400078, 64, 0, 0, 64, 56, 1, 0, 0, 0)
        header += struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0, 120 + len(code), 4096, 4096)
        (root / "example.elf").write_bytes(header + code)
    else:
        if args.sample is None:
            parser.error("--sample is required on execution targets")
        shutil.copyfile(args.sample, root / "example.elf")
    shutil.copyfile("docs/candidate.md", root / "README.md")
    manifest = dict(version=version, commit=commit, target=target, build_host=platform.platform(),
                    files={p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(root.iterdir())})
    (root / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    archive = Path(shutil.make_archive(str(output / name), "zip", root))
    archive.with_suffix(".zip.sha256").write_text(hashlib.sha256(archive.read_bytes()).hexdigest() +
                                                 "  " + archive.name + "\n")
    print(archive)
