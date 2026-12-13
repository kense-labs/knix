"""Run and independently check the complete Linux file-vector matrix from a ZIP."""
import argparse
import io
import json
from pathlib import Path
import sys
import tempfile
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from delivery import encode, inspect_payload, sha
from host_vectors import exercise
from qualification import require


def check_record(report, inventory, fixture_sha256):
    require(report["zip_sha256"] == inventory["zip_sha256"], "wrong vector package")
    require(report["fixture"] == fixture_sha256, "wrong vector fixture")
    for key, name in (("controller", "knix"), ("bootstrap", "knix-bootstrap")):
        require(report[key] == inventory["files"][name]["sha256"], "wrong vector " + name)
    expected = []
    for op in ("read", "write", "pread", "pwrite"):
        for case in ("valid", "first", "late", "alias"):
            if op in ("write", "pwrite") and case == "alias":
                continue
            data = ("4142" if op in ("write", "pwrite") and case == "valid" else "0000") + "00"*6 + "5a"
            for mode in ("native", "--rw", "--rw-exclusive"):
                expected.append(dict(operation=op, case=case, mode=mode, exit=42, data=data, passed=True))
    require(encode(report["records"]) == encode(expected), "file vector result or coverage mismatch")


def check(report, inventory, fixture):
    check_record(report, inventory, sha(fixture))


def run(archive, rebuild, fixture, out, target, commit, development):
    data = archive.read_bytes()
    _, inventory = inspect_payload(data, rebuild.read_bytes(), target, commit, development)
    with tempfile.TemporaryDirectory() as tmp, zipfile.ZipFile(io.BytesIO(data)) as bundle:
        root = Path(tmp)
        sample = fixture.read_bytes()
        for name in ("knix", "knix-bootstrap", "host-vectors.elf"):
            path = root / name
            path.write_bytes(sample if name.endswith(".elf") else bundle.read(name))
            path.chmod(0o500)
        records = exercise(root / "knix", root / "host-vectors.elf")
        report = dict(zip_sha256=sha(data), fixture=sha((root / "host-vectors.elf").read_bytes()),
                      controller=sha((root / "knix").read_bytes()),
                      bootstrap=sha((root / "knix-bootstrap").read_bytes()), records=records)
        with out.open("xb") as output:
            output.write(encode(report))
        check(report, inventory, sample)
        print(target, len(records), "package vector transfers passed", report["zip_sha256"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("archive", "rebuild", "fixture", "out"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--target", choices=("linux-x64", "linux-arm64"), required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--development", action="store_true")
    run(**vars(parser.parse_args()))
