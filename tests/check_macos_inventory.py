"""Repeat the trusted macOS run from a second directory and reject changed artifacts."""
import argparse
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/macos_inventory.py"


def exercise(work, args):
    binary, sample = work / "knix", work / "example.elf"
    shutil.copy(args.binary, binary)
    shutil.copy(args.sample, sample)

    def run(name, reason=None):
        output = work / (name + ".json")
        result = subprocess.run([sys.executable, SCRIPT, binary, sample, args.inventory, output],
                                capture_output=True, text=True, timeout=60)
        if reason:
            if not result.returncode or reason not in result.stderr or output.exists():
                raise ValueError((name, result.stderr))
        elif result.returncode or output.read_bytes() != args.reference.read_bytes():
            raise ValueError((name, result.stderr))
        print(name, "passed")

    run("relocated")
    sample.write_bytes(b"not the packaged sample")
    run("changed-sample", "wrong sample")
    shutil.copy(args.sample, sample)
    with binary.open("ab") as stream:
        stream.write(b"!")
    run("changed-controller", "wrong executable")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("binary", "sample", "inventory", "reference"):
        parser.add_argument(arg, type=Path)
    with tempfile.TemporaryDirectory(prefix="dyld inventory ") as tmp:
        exercise(Path(tmp), parser.parse_args())
