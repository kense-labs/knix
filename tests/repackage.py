"""Repackage identical bytes with different mtimes, modes and timezone."""
import json
import zipfile
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def main():
    directory = Path(sys.argv[1])
    archive, = directory.glob("*.zip")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        with zipfile.ZipFile(archive) as bundle:
            target = json.loads(bundle.read("manifest.json"))["target"]
            for name in bundle.namelist():
                if name in ("knix", "knix.exe", "knix-bootstrap", "example.elf"):
                    item = bundle.extract(name, root)
                    os.utime(item, (1000000000, 1000000000))
                    os.chmod(item, 0o600)
        subprocess.run([sys.executable, "scripts/package.py", root, "--target", target,
                        "--sample", root / "example.elf", "--output", root / "out"],
                       env=dict(os.environ, TZ="Pacific/Honolulu"), check=True)
        for item in (archive, archive.with_suffix(".zip.sha256")):
            if item.read_bytes() != (root / "out" / item.name).read_bytes():
                raise RuntimeError(f"non-reproducible {item.name}")
        print("identical ZIP and digest", target)


if __name__ == "__main__":
    main()
