"""Stage only the selected native binaries and a project-owned ELF example."""
import argparse
import hashlib
import json
from pathlib import Path
import time
import zipfile
import shutil
import struct
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("source", type=Path)
parser.add_argument("--sample", type=Path)
parser.add_argument("--target", choices=("windows-x64", "linux-x64", "linux-arm64", "macos-arm64"),
                    required=True)
parser.add_argument("--output", type=Path, default=Path("build/packages"))
args = parser.parse_args()
target = args.target
commit = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
dirty = bool(subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=normal"]))
epoch = int(subprocess.check_output(["git", "log", "-1", "--format=%ct"]))
version = f"{'dev' if dirty else 'rc'}-{commit[:12]}"
name = f"knix-{target}-{version}"
output = args.output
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
    shutil.copyfile("scripts/knixctl.py", root / "knixctl.py")
    files = {}
    entries = []
    for index, path in enumerate(sorted(root.iterdir())):
        payload = path.read_bytes()
        files[path.name] = hashlib.sha256(payload).hexdigest()
        entries.append(dict(SPDXID=f"SPDXRef-File-{index}", fileName="./" + path.name,
                            checksums=[dict(algorithm="SHA1", checksumValue=hashlib.sha1(payload).hexdigest()),
                                       dict(algorithm="SHA256", checksumValue=files[path.name])],
                            licenseConcluded="NOASSERTION", copyrightText="NOASSERTION"))
    identity = hashlib.sha256(json.dumps([commit, name, files], sort_keys=True).encode()).hexdigest()
    sbom = dict(spdxVersion="SPDX-2.3", dataLicense="CC0-1.0", SPDXID="SPDXRef-DOCUMENT", name=name,
                documentNamespace=f"https://github.com/kense-labs/knix/spdx/{identity}",
                creationInfo=dict(creators=["Tool: knix-package"], created=time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                                                                       time.gmtime(epoch))),
                documentDescribes=[e["SPDXID"] for e in entries], files=entries)
    inventory = root / "sbom.spdx.json"
    inventory.write_bytes((json.dumps(sbom, sort_keys=True, indent=2) + "\n").encode())
    files[inventory.name] = hashlib.sha256(inventory.read_bytes()).hexdigest()
    manifest = dict(version=version, commit=commit, dirty=dirty, target=target, files=files)
    (root / "manifest.json").write_bytes((json.dumps(manifest, indent=2) + "\n").encode())
    archive = output / (name + ".zip")
    with zipfile.ZipFile(archive, "w") as bundle:
        for path in sorted(root.iterdir()):
            info = zipfile.ZipInfo(path.name)  # fixed timestamp, ZIP_STORED
            info.create_system = 3
            info.external_attr = (0o100755 if path.name in binaries else 0o100644) << 16
            bundle.writestr(info, path.read_bytes())
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    archive.with_suffix(".zip.sha256").write_bytes(f"{digest}  {archive.name}\n".encode())
    print(archive.resolve())
