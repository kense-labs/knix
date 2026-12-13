"""Check an isolated candidate archive using only Python and the host OS."""
import hashlib
import json
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import zipfile


def check(path, expected):
    if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
        raise ValueError(f"SHA-256 mismatch for {path.name}")


def inventory(root, manifest):
    sbom = json.loads((root / "sbom.spdx.json").read_bytes())
    files = sbom["files"]
    names = {"./" + name for name in manifest["files"] if name != "sbom.spdx.json"}
    if (sbom["spdxVersion"] != "SPDX-2.3" or len(files) != len(names)
            or {f["fileName"] for f in files} != names
            or len({f["SPDXID"] for f in files}) != len(files)
            or sbom["documentDescribes"] != [f["SPDXID"] for f in files]):
        raise ValueError("incorrect file inventory")
    for entry in files:
        data = (root / entry["fileName"]).read_bytes()
        expected = {"SHA1": hashlib.sha1(data).hexdigest(), "SHA256": hashlib.sha256(data).hexdigest()}
        if {c["algorithm"]: c["checksumValue"] for c in entry["checksums"]} != expected:
            raise ValueError("incorrect inventory checksum")


# Keep the standalone smoke test usable for the four archived pre-SBOM
# candidates in docs/rc-1bcf175.json, without exempting any new ZIP.
ARCHIVED = {
    "25779bfd166cc4099ed969db1194eeab0e8f14179ab0cc12a507d2ce44c33e6a",
    "7267389865d47f8ebaea5c1e221f6da59989e5e0250f5b2c17afef81defd7906",
    "3479d60a06b41a73c57dac84355673119b233c07b53172fd5a960f71cfbcbdb8",
    "a4beac749ebbdfe9c60b7bd5c6bd58ee74337ba19f7ec989770d989cddb45d3b",
}


def stage(directory, root, expected=None):
    archive, = directory.glob("*.zip")
    digest_zip = archive.with_suffix(".zip.sha256").read_text().split()[0]
    check(archive, digest_zip)
    with zipfile.ZipFile(archive) as bundle:
        names = bundle.namelist()
        if len(names) != len(set(names)) or any("/" in n or "\\" in n or ":" in n or
                                               n in ("", ".", "..") for n in names):
            raise ValueError("duplicate or non-flat archive entry")
        bundle.extractall(root)
    manifest = json.loads((root / "manifest.json").read_text())
    if set(p.name for p in root.iterdir()) != set(manifest["files"]) | {"manifest.json"}:
        raise ValueError("unexpected package contents")
    for file, digest in manifest["files"].items():
        check(root / file, digest)
    if digest_zip not in ARCHIVED:
        inventory(root, manifest)
        if expected and manifest["dirty"] is not False:
            raise ValueError("uncommitted build")
    system = platform.system()
    arch = "arm64" if platform.machine().lower() in ("arm64", "aarch64") else "x64"
    target = ("macos" if system == "Darwin" else system.lower()) + "-" + arch
    if manifest["target"] != target or (expected and manifest["commit"] != expected):
        raise ValueError(manifest)
    print(manifest["version"], target, "checksums verified")
    if system != "Windows":
        (root / "knix").chmod(0o755)
        if system == "Linux":
            (root / "knix-bootstrap").chmod(0o755)
    binary = root / ("knix.exe" if system == "Windows" else "knix")
    return binary, manifest


def verify(directory):
    with tempfile.TemporaryDirectory(prefix="knix clean ") as tmp:
        root = Path(tmp)
        binary, manifest = stage(directory, root, sys.argv[2] if len(sys.argv) > 2 else None)
        system = platform.system()
        sample = root / "example.elf"

        def run(status, *args):
            result = subprocess.run([binary, *args], cwd=root, env=environment, timeout=15, capture_output=True)
            if result.returncode != status:
                raise RuntimeError(result)
            print(args[0], "exit", status)
            return result.stdout

        import os
        environment = {k: v for k, v in os.environ.items() if k.upper() in
                       ("SYSTEMROOT", "WINDIR", "TEMP", "TMP", "USERPROFILE", "LOCALAPPDATA", "APPDATA")}
        environment["PATH"] = str(root)
        if shutil.which("k", path=environment["PATH"]):
            raise RuntimeError("unexpected K compiler")
        if not run(0, "inspect", sample):
            raise RuntimeError("empty inspection")
        if system == "Darwin":
            run(125, "run", "--", sample)
            return
        if system == "Windows":
            run(0, "admit", sample)
        if run(42, "run", "--", sample) != b"hello from knix\n":
            raise RuntimeError("incorrect greeting")
        work = root / "scratch"
        work.mkdir()
        data = root / "input"
        data.write_bytes(b"knix")
        run(0, "run", "--ro", "/input", data, "--rw", work, "--", sample)
        if (work / "result").read_bytes() != b"knix" or data.read_bytes() != b"knix":
            raise RuntimeError("workspace or snapshot mismatch")
        data.write_bytes(b"wait")
        run(124, "run", "--timeout", "1000", "--ro", "/input", data, "--", sample)


if __name__ == "__main__":
    verify(Path(sys.argv[1]).resolve())
