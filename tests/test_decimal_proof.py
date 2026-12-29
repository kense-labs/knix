"""Validate the inductive parser evidence and the installed CLI cases."""
import gzip
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "tests/decimal_proof"
sys.path.insert(0, str(HERE))
from check import model, sha
from cli import LIMITS, cases
from archive_inputs import archived

DATA = ROOT / "docs/evidence/ga-dev"
PROOF = DATA / "decimal"


class Decimal(unittest.TestCase):
    def test_evidence(self):
        report = json.loads((PROOF / "report.json").read_bytes())
        self.assertEqual(report["baseline_sha256"], sha((DATA / "provenance/release-proofs.json").read_bytes()))
        self.assertEqual(report["arm_sha256"], sha((DATA / "provenance/linux-arm64-proof/report.json").read_bytes()))
        paths = [HERE / name for name in ("step.c", "check.py", "cli.py")] + [HERE.parent / "formal/decimal.py"]
        self.assertEqual(report["files"], {p.name: sha(archived(p.relative_to(ROOT).as_posix())) for p in paths})
        logs = json.loads(gzip.decompress((PROOF / "logs.json.gz").read_bytes()))
        self.assertEqual(report["logs"], {k: sha(v.encode()) for k, v in logs.items()})
        self.assertEqual(len(logs), 10)
        for arch in ("x86_64", "arm64"):
            for name in ("proof", "coverage", "upper", "lower", "digit"):
                key = arch + "/" + name
                text = logs[key]
                self.assertIn("Adding CPROVER library (" + arch + ")", text)
                if name == "proof":
                    self.assertIn("** 0 of 89 failed", text)
                    self.assertTrue(text.rstrip().endswith("VERIFICATION SUCCESSFUL"))
                    for label in ("empty rejected", "exact prefix continuation", "exact prefix value",
                                  "exact final acceptance", "strict progress", "invariant retained"):
                        self.assertIn(label + ": SUCCESS", text)
                elif name == "coverage":
                    self.assertIn("** 6 of 6 covered (100.0%)", text)
                else:
                    self.assertTrue(text.rstrip().endswith("VERIFICATION FAILED"))
                    label = "exact final acceptance" if name == "lower" else "exact prefix continuation"
                    self.assertIn(label + ": FAILURE", text)
        with self.assertRaises(ValueError):
            model(b"changed loop")

    def test_current_boundaries(self):
        for option, maximum in (("--mem-limit", 2047), ("--max-procs", 64)):
            self.assertEqual(LIMITS[option], (1, maximum))
            observed = {(int(v), ok) for name, v, ok in cases() if name == option and v.isdecimal() and len(v) > 4096}
            self.assertIn((maximum, True), observed)
            self.assertIn((maximum + 1, False), observed)

    def test_packages(self):
        legacy = {**LIMITS, "--mem-limit": (1, 256), "--max-procs": (1, 16)}
        expected = [[opt, len(text), sha(text.encode()), ok, 126 if ok else 2] for opt, text, ok in cases(legacy)]
        self.assertEqual(len(expected), 54)
        for target in ("linux-x64", "windows-x64", "linux-arm64"):
            direct = json.loads((DATA / "provenance" / (target + ".json")).read_bytes())["files"]
            binary = "knix.exe" if target.startswith("windows") else "knix"
            row = json.loads((PROOF / (target + ".json")).read_bytes())
            self.assertEqual(row, dict(schema=1, target=target, controller=direct[binary]["sha256"],
                                       sample=direct["example.elf"]["sha256"], guest_exit=42, cases=expected))


if __name__ == "__main__":
    unittest.main()
