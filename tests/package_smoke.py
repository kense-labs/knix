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


def verify(directory):
    archive, = directory.glob("*.zip")
    check(archive, archive.with_suffix(".zip.sha256").read_text().split()[0])
    with tempfile.TemporaryDirectory(prefix="knix clean ") as tmp:
        root = Path(tmp)
        with zipfile.ZipFile(archive) as bundle:
            bundle.extractall(root)
        manifest = json.loads((root / "manifest.json").read_text())
        if set(p.name for p in root.iterdir()) != set(manifest["files"]) | {"manifest.json"}:
            raise ValueError("unexpected package contents")
        for file, digest in manifest["files"].items():
            check(root / file, digest)
        system = platform.system()
        arch = "arm64" if platform.machine().lower() in ("arm64", "aarch64") else "x64"
        target = ("macos" if system == "Darwin" else system.lower()) + "-" + arch
        if manifest["target"] != target or (len(sys.argv) > 2 and manifest["commit"] != sys.argv[2]):
            raise ValueError(manifest)
        print(manifest["version"], target, "checksums verified")
        if system != "Windows":
            for executable in root.glob("knix*"):
                executable.chmod(0o755)
        binary = root / ("knix.exe" if system == "Windows" else "knix")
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
