"""Check the archived ARM64 replay and reject substituted models or binaries."""
import gzip
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from compare_solver_logs import compare, read
from proof_arm64 import audit, bind
from proof_bundle import checksum, digest


DATA = Path(__file__).resolve().parents[1] / "docs/evidence/ga-dev/provenance"


class ArmProof(unittest.TestCase):
    def test_replay(self):
        base = json.loads((DATA / "release-proofs.json").read_bytes())
        arm = DATA / "linux-arm64-proof"
        report = json.loads((arm / "report.json").read_bytes())
        logs = json.loads(gzip.decompress((arm / "solver-logs.json.gz").read_bytes()))
        audit(logs)
        original = read(DATA / "release-proofs.json")
        self.assertEqual(compare(original, logs), 924)
        self.assertEqual(report["arch"], "arm64")
        self.assertEqual(report["target"], "linux-arm64")
        self.assertEqual(report["auditor_sha256"], digest(Path(__file__).with_name(
            "proof_arm64.py").read_bytes().replace(b"\r\n", b"\n")))
        self.assertEqual(report["baseline_sha256"], checksum(DATA / "release-proofs.json"))
        self.assertEqual(report["controller_c"], base["proof_bundle"]["generated"]["linux"])
        self.assertEqual(report["reports"], base["proof_bundle"]["reports"])
        self.assertEqual(set(logs), {k for k in base["log_sha256"] if not k.startswith("delivery-proof/")})
        self.assertEqual(report["log_sha256"], {k: digest(v.encode()) for k, v in logs.items()})
        arm_build = json.loads((DATA / "rebuild.json").read_bytes())["targets"]["linux-arm64"]
        self.assertEqual(report["files"], arm_build["matches"])
        self.assertEqual(report["binding"], dict(commit=base["commit"], zip_sha256=arm_build["zip_sha256"],
                         rebuild_sha256=arm_build["report_sha256"],
                         dependencies_sha256=checksum(DATA / "linux-arm64.json")))
        self.assertEqual(report["dirty"], base["dirty"])

    def test_property_substitution(self):
        row = "Adding CPROVER library (x86_64)\n[check.1] line 1 test: SUCCESS"
        other = row.replace("x86_64", "arm64")
        self.assertEqual(compare({"a": row}, {"a": other}), 1)
        for wrong in (other.replace("test", "other"), other.replace("SUCCESS", "FAILURE"),
                      other.replace("check.1", "check.2"), other + "\n[check.1] line 1 test: SUCCESS"):
            with self.assertRaisesRegex(ValueError, "different properties"):
                compare({"a": row}, {"a": wrong})

    def test_reject_host_model(self):
        with self.assertRaises(ValueError):
            audit({})
        logs = json.loads(gzip.decompress((DATA / "solver-logs.json.gz").read_bytes()))
        with self.assertRaisesRegex(ValueError, "missing ARM64"):
            audit(logs)

    def test_bind(self):
        from proof_bundle import encode
        with TemporaryDirectory() as tmp:
            build = Path(tmp)
            binary = b"\x7fELF\x02\x01" + bytes(12) + b"\xb7\x00"
            (build / "knix.c").write_bytes(b"controller")
            files = {}
            for name in ("knix", "knix-bootstrap"):
                (build / name).write_bytes(binary)
                files[name] = digest(binary)
            bundle = dict(source_sha256="tree", generated=dict(linux=digest(b"controller")))
            record = dict(target="linux-arm64", commit="one", dirty=False, source_sha256="tree", matches=files)
            base = dict(kind="knix-release-proofs", commit="one", dirty=False, proof_bundle=bundle,
                        proof_bundle_sha256=digest(encode(bundle)))
            self.assertEqual(bind(record, base, build), bundle)
            for key, value in (("target", "linux-x64"), ("dirty", True), ("commit", "other"),
                               ("source_sha256", "other")):
                with self.assertRaises(ValueError):
                    bind({**record, key: value}, base, build)
            (build / "knix.c").write_bytes(b"other")
            with self.assertRaisesRegex(ValueError, "generated C"):
                bind(record, base, build)
            (build / "knix.c").write_bytes(b"controller")
            host = binary[:-2] + b"\x3e\x00"
            (build / "knix-bootstrap").write_bytes(host)
            with self.assertRaisesRegex(ValueError, "knix-bootstrap"):
                bind(record, base, build)
            files["knix-bootstrap"] = digest(host)
            with self.assertRaisesRegex(ValueError, "AArch64"):
                bind(record, base, build)


if __name__ == "__main__":
    unittest.main()
