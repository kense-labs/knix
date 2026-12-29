"""Offline validation of generated option models, solver logs and native behavior."""
from archive_inputs import archived
import gzip
import hashlib
import json
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "docs/evidence/ga-dev"
EVIDENCE = DATA / "grants"
TARGETS = ("linux-x64", "linux-arm64", "windows-x64")


def load(path):
    return json.loads(path.read_bytes())


def checksum(path):
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def baseline_hash(name):
    old = EVIDENCE / "baseline" / (name + ".txt")
    if old.exists():
        return checksum(old)
    return hashlib.sha256(archived("tests/grant_proof/" + name)).hexdigest()


class GrantProof(unittest.TestCase):
    def test_packages(self):
        expected = []
        for option in ("--rlimit-nice", "--rlimit-rtprio", "--mem-limit", "--max-fds",
                       "--max-procs", "--timeout", "--output-limit"):
            for wrong in (option[:-1] + "x", option + "x", option[:-1]):
                expected.append(dict(options=[wrong, "1000" if option == "--timeout" else "10"], exit=2))
        for first, last, result in ((1000, 99, 2), (10000, 1000, 124), (1000, 10000, 14)):
            expected.append(dict(options=["--timeout", str(first), "--timeout", str(last)], exit=result))
        for name in TARGETS:
            direct = load(DATA / "provenance" / (name + ".json"))["files"]
            binary = "knix.exe" if name == "windows-x64" else "knix"
            self.assertEqual(load(EVIDENCE / (name + ".json")), dict(
                schema=1, target=name, controller=direct[binary]["sha256"],
                sample=direct["example.elf"]["sha256"], cases=expected))

    def test_models(self):
        record = load(EVIDENCE / "report.json")
        self.assertEqual(record["schema"], 1)
        self.assertEqual(record["decimal_sha256"], checksum(DATA / "decimal/report.json"))
        self.assertEqual(record["files"], {name: baseline_hash(name)
                                           for name in ("dispatch.c", "check.py", "extract.py")})
        baseline = load(DATA / "provenance/release-proofs.json")
        arm = load(DATA / "provenance/linux-arm64-proof/report.json")
        self.assertEqual(set(record["targets"]), set(TARGETS))
        for target, info in record["targets"].items():
            self.assertEqual(info["generated"], arm["controller_c"] if target == "linux-arm64"
                             else baseline["packages"][target]["generated"])
            self.assertEqual(info["model"], checksum(EVIDENCE / (target.split("-")[0] + ".h")))
            self.assertEqual(info["arch"], "arm64" if target.endswith("arm64") else "x86_64")

    def test_logs(self):
        record = load(EVIDENCE / "report.json")
        logs = json.loads(gzip.decompress((EVIDENCE / "logs.json.gz").read_bytes()))
        self.assertEqual(record["logs"], {k: hashlib.sha256(v.encode()).hexdigest() for k, v in logs.items()})
        failures = dict(field="exact grant update", range="correct interval",
                        reject="exact acceptance", option="exact option matching")
        self.assertEqual(len(logs), 18)
        for target in TARGETS:
            row = record["targets"][target]
            for name in ("proof", "cover", *failures):
                text = logs[target + "/" + name]
                self.assertIn("Adding CPROVER library (" + row["arch"] + ")", text)
                value = row["results"][name]
                if name == "proof":
                    count, = re.findall(r"^\*\* 0 of ([1-9]\d*) failed ", text, re.M)
                    self.assertEqual(value, int(count))
                    self.assertIn("VERIFICATION SUCCESSFUL", text)
                    for prop in [*failures.values(), "uses supplied value slice"]:
                        self.assertIn(prop + ": SUCCESS", text)
                elif name == "cover":
                    self.assertEqual(value, 12)
                    self.assertIn("** 12 of 12 covered (100.0%)", text)
                else:
                    self.assertEqual(value, "counterexample")
                    self.assertIn(failures[name] + ": FAILURE", text)
                    self.assertIn("VERIFICATION FAILED", text)


if __name__ == "__main__":
    unittest.main()
