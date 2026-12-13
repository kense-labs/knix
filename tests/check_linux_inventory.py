"""Check the host report against trusted native outputs and deliberately mismatched copies."""
import argparse
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/linux_inventory.py"


def exercise(work, directory, inventory, reference):
    def check(name, reject=False):
        report = work / (name + ".json")
        result = subprocess.run([sys.executable, SCRIPT, work, inventory, report],
                                capture_output=True, text=True, timeout=45)
        if reject:
            if not result.returncode or "wrong executable" not in result.stderr or report.exists():
                raise ValueError((name, result.stderr))
        elif result.returncode or report.read_bytes() != reference.read_bytes():
            raise ValueError((name, result.stderr))
        print(name, "passed")

    for name in ("knix", "knix-bootstrap"):
        # Installed binaries may be read-only. Mutate only the private test copy.
        shutil.copyfile(directory / name, work / name)
        (work / name).chmod(0o700)
    check("repeat")
    with (work / "knix-bootstrap").open("ab") as stream:
        stream.write(b"!")
    check("changed-bootstrap", reject=True)
    shutil.copy(directory / "knix-bootstrap", work / "knix")
    check("wrong-controller", reject=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("directory", "inventory", "reference"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        exercise(Path(tmp), args.directory, args.inventory, args.reference)
