"""Assemble the offline Hyper-V test payload for RC 1bcf175."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from o24_windows_bash import FILES

# Aggregate of the sorted SHA-256 ledger for windows-user-mode-suite, run 48926969861.
SUITE = "3c16ebe7c6f58d91f0ae9c58e2e79858c5ea4b594796155dd8504cd433f378b0"
TOOLS = [
    ("python.zip", "python", "4acbed6dd1c744b0376e3b1cf57ce906f9dc9e95e68824584c8099a63025a3c3"),
    ("psutil-7.2.2-cp37-abi3-win_amd64.whl", "python",
     "eb7e81434c8d223ec4a219b5fc1c47d0417b12be7ea866e24fb5ad6e84b3d988"),
]


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def check(path, expected):
    if digest(path) != expected:
        raise ValueError(f"Unexpected SHA-256 for {path}")


def build(out, artifacts, bundle, tools):
    def add(name, data):
        # Fixed ZIP metadata avoids timestamp and host OS differences.
        info = ZipInfo(name)
        info.create_system = 0
        out.writestr(info, data, compress_type=ZIP_DEFLATED, compresslevel=3)

    record = ROOT / "docs/rc-1bcf175.json"
    target = json.loads(record.read_text())["targets"]["windows-x64"]
    package, = (artifacts / "candidate-windows-2025").glob("*.zip")
    check(package, target["zip"])
    suite = artifacts / "windows-user-mode-suite"
    check(suite / "knix.exe", target["binaries"]["knix.exe"])
    files = sorted(suite.iterdir())
    ledger = "".join(f"{digest(p)}  {p.name}\n" for p in files)
    if sha256(ledger.encode()).hexdigest() != SUITE:
        raise ValueError("Unexpected Windows CI suite")
    add("suite.sha256", ledger)
    add("record.json", record.read_bytes())
    for path in (package, package.with_suffix(".zip.sha256")):
        add("package/" + path.name, path.read_bytes())
    for path in files:
        add("suite/" + path.name, path.read_bytes())
    for name, (_, expected) in FILES.items():
        check(bundle / name, expected)
        add("bundle/" + name, (bundle / name).read_bytes())
    for name in ("qualify_windows.py", "windows_controller_exit.py", "o23_lifecycle.py",
                 "o24_windows_bash.py", "package_smoke.py", "benchmark/windows.ps1"):
        add("tests/" + name, (ROOT / "tests" / name).read_bytes())
    for archive, folder, expected in TOOLS:
        check(tools / archive, expected)
        with ZipFile(tools / archive) as z:
            for name in z.namelist():
                if name.endswith("/"):
                    continue
                data = z.read(name)
                if name == "python312._pth":
                    data = b"python312.zip\r\n.\r\n..\\tests\r\n"
                add(folder + "/" + name, data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifacts", type=Path)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("tools", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    with TemporaryDirectory(dir=args.output.parent) as work:
        path = Path(work) / args.output.name
        with ZipFile(path, "w") as out:
            build(out, args.artifacts, args.bundle, args.tools)
        with ZipFile(path) as z:
            if z.testzip() or len({n.casefold() for n in z.namelist()}) != len(z.namelist()):
                raise ValueError("Corrupt or ambiguous archive")
            print(len(z.namelist()), "files")
        checksum = f"{digest(path)}  {path.name}\n"
        path.replace(args.output)
        args.output.with_suffix(".zip.sha256").write_text(checksum)
        print(checksum, end="")


if __name__ == "__main__":
    main()
