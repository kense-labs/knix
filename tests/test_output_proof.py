"""Validate quota models, solver logs and shared stdout/stderr behavior."""
from archive_inputs import archived
from output_proof.guest import CASES, expected, summary
import gzip
import hashlib
import json
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "docs/evidence/ga-dev"
EVIDENCE = DATA / "output"
TARGETS = ("linux-x64", "linux-arm64", "windows-x64")


def load(path):
    return json.loads(path.read_bytes())


def checksum(path):
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def archived_hash(name):
    return hashlib.sha256(archived("tests/output_proof/" + name)).hexdigest()


def baseline_hash(name):
    old = EVIDENCE / "baseline" / (name + ".txt")
    return checksum(old) if old.exists() else archived_hash(name)


class OutputGuest(unittest.TestCase):
    def test_packages(self):
        fixtures = load(EVIDENCE / "fixtures.json")
        for file in ("guest.py", "quota.k", "quota_abi.k"):
            self.assertEqual(baseline_hash(file), fixtures[file])
        for name in TARGETS:
            windows = name == "windows-x64"
            direct = load(DATA / "provenance" / (name + ".json"))["files"]
            binary = "knix.exe" if windows else "knix"
            self.assertEqual(load(EVIDENCE / (name + ".json")), dict(
                schema=1, system=name.split("-")[0], controller=direct[binary]["sha256"],
                fixture=fixtures["aarch64.elf" if name.endswith("arm64") else "x86_64.elf"],
                results=[summary(case, *expected(case, windows)) for case in CASES]))


class OutputProof(unittest.TestCase):
    evidence = EVIDENCE
    model = "meter.c"

    def failures(self, target):
        if target == "windows-x64":
            return dict(debit="exact debit", record="record metadata")
        return dict(debit="exact debit", offer="exact relay extent")

    def properties(self, target):
        return self.failures(target).values()

    def test_models(self):
        record = load(self.evidence / "report.json")
        self.assertEqual(record["schema"], 1)
        self.assertEqual(record["release_sha256"], checksum(DATA / "provenance/release-proofs.json"))
        self.assertEqual(record["arm_sha256"], checksum(DATA / "provenance/linux-arm64-proof/report.json"))
        self.assertEqual(record["files"], {name: baseline_hash(name)
                                           for name in (self.model, "check.py", "extract.py")})
        baseline = load(DATA / "provenance/release-proofs.json")
        arm = load(DATA / "provenance/linux-arm64-proof/report.json")
        self.assertEqual(set(record["targets"]), set(TARGETS))
        for target, info in record["targets"].items():
            self.assertEqual(info["generated"], arm["controller_c"] if target == "linux-arm64"
                             else baseline["packages"][target]["generated"])
            self.assertEqual(info["model"], checksum(self.evidence / (target.split("-")[0] + ".h")))
            self.assertEqual(info["arch"], "arm64" if target.endswith("arm64") else "x86_64")

    def test_logs(self):
        record = load(self.evidence / "report.json")
        self.validate_logs(record, self.evidence, TARGETS)

    def validate_logs(self, record, directory, targets):
        logs = json.loads(gzip.decompress((directory / "logs.json.gz").read_bytes()))
        self.assertEqual(record["logs"], {k: hashlib.sha256(v.encode()).hexdigest() for k, v in logs.items()})
        self.assertEqual(len(logs), 4 * len(targets))
        for target in targets:
            failures = self.failures(target)
            row = record["targets"][target]
            for name in ("proof", "cover", *failures):
                text = logs[target + "/" + name]
                self.assertIn("Adding CPROVER library (" + row["arch"] + ")", text)
                value = row["results"][name]
                if name == "proof":
                    count, = re.findall(r"^\*\* 0 of ([1-9]\d*) failed ", text, re.M)
                    self.assertEqual(value, int(count))
                    self.assertIn("VERIFICATION SUCCESSFUL", text)
                    for prop in self.properties(target):
                        self.assertIn(prop + ": SUCCESS", text)
                elif name == "cover":
                    self.assertEqual(value, 7)
                    self.assertIn("** 7 of 7 covered (100.0%)", text)
                else:
                    self.assertEqual(value, "counterexample")
                    self.assertIn(failures[name] + ": FAILURE", text)
                    self.assertIn("VERIFICATION FAILED", text)


class VectorProof(OutputProof):
    evidence = EVIDENCE / "vector"
    model = "vector.c"

    def properties(self, target):
        specific = ["vector record", "record count", "header size"] if target == "windows-x64" else ["bounded request"]
        return [*super().properties(target), "quota invariant", "inductive bound", *specific]

    def failures(self, target):
        return dict(sum="partial total", short="continue only on full span")


class TableProof(OutputProof):
    evidence = EVIDENCE / "table"
    model = "table.c"

    def failures(self, target):
        return dict(count="table admission", endian="little endian fields")

    def properties(self, target):
        reads = [] if target == "windows-x64" else ["read extent", "read location"]
        return [*super().properties(target), "access gate", "read permission", "selected row",
                "slice bounds", "row bounds", *reads]


class SnapshotProof(unittest.TestCase):
    directory = EVIDENCE / "snapshot"

    def test_linux_models(self):
        native = load(self.directory / "native.json")["files"]
        key = "src/application/guest_io.k"
        self.assertEqual(native[key], load(DATA / "writev/rebuild.json")["sources"][key])
        recorded = load(DATA / "ga-check/linux-x64/rebuild.json")
        self.assertEqual(recorded["sources"][key], hashlib.sha256(archived(key)).hexdigest())
        self.assertEqual(recorded["matches"]["knix"], load(DATA / "host-vectors/after.json")["controller"])
        for cls in (OutputProof, VectorProof, TableProof):
            test = cls()
            folder = self.directory / Path(test.model).stem
            record = load(folder / "report.json")
            self.assertEqual(record["kind"], "development")
            self.assertEqual(record["files"], {name: archived_hash(name)
                                               for name in (test.model, "check.py", "extract.py")})
            self.assertEqual(set(record["targets"]), set(TARGETS[:2]))
            for target, info in record["targets"].items():
                self.assertEqual(info["generated"], native["build/knix.c"])
                self.assertEqual(info["model"], checksum(folder / "linux.h"))
                self.assertEqual(info["arch"], "arm64" if target.endswith("arm64") else "x86_64")
            test.validate_logs(record, folder, TARGETS[:2])

    def test_snapshot_guests(self):
        native = load(self.directory / "native.json")
        inputs = load(self.directory / "inputs.json")
        for file in ("guest.py", "quota.k", "quota_abi.k"):
            self.assertEqual(inputs[file], hashlib.sha256(archived("tests/output_proof/" + file)).hexdigest())
        self.assertEqual(inputs["x86_64.elf"], native["files"]["x86_64.elf"])
        self.assertEqual(native["results"], {case: dict(exit=42, stdout="", stderr="Z" if case == "table-last" else "")
                                             for case in CASES if case.startswith("table-")})
        for target in TARGETS:
            windows = target == "windows-x64"
            if windows:
                binary = load(DATA / "provenance/windows-x64.json")["files"]["knix.exe"]["sha256"]
            elif target == "linux-x64":
                binary = native["files"]["build/knix"]
            else:
                binary = inputs["arm64-controller"]
            self.assertEqual(load(self.directory / (target + ".json")), dict(
                schema=1, system=target.split("-")[0], controller=binary,
                fixture=inputs["aarch64.elf" if target == "linux-arm64" else "x86_64.elf"],
                results=[summary(case, *expected(case, windows)) for case in CASES]))


if __name__ == "__main__":
    unittest.main()
