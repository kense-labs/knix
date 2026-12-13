"""Check which changes are allowed when reproducing generated proof inputs."""
import gzip
import json
import re
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from proof_bundle import debug_source, match, digest, encode
from proof_release import link
from archive_solver_logs import collect


class ProofInputs(unittest.TestCase):
    def test_debug_paths(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            path = root / "check.c"
            path.write_text(f'#line 7 "{root}/src/guard.k"\nint allowed = 0;\n')
            expected = debug_source(path, root)
            self.assertEqual(expected, b'#line 7 "src/guard.k"\nint allowed = 0;\n')
            for other in (f'#line 8 "{root}/src/guard.k"\nint allowed = 0;\n',
                          f'#line 7 "{root}/src/guard.k"\nint allowed = 1;\n',
                          f'#line 7 "{root}-other/src/guard.k"\nint allowed = 0;\n'):
                path.write_text(other)
                with self.assertRaisesRegex(ValueError, "proof input mismatch"):
                    match(debug_source(path, root), expected, "check")

    def test_nested_toolchain(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            path = root / "check.c"
            k = root / ".cache/k"
            line = f'#line 8 "{k.parent}/stdlib/std.k"'
            path.write_text(line + "\n" + "const char *s = " + line[8:] + ";")
            first = debug_source(path, root, k)
            self.assertEqual(first, debug_source(path, root / "replay", k))
            self.assertIn(b'@k-stdlib/std.k', first)
            self.assertIn(str(k.parent).encode(), first)
            self.assertNotEqual(first, debug_source(path, root, root / "other/k"))

    def test_workspace_positions(self):
        data = Path(__file__).resolve().parents[1] / "docs/evidence/ga-dev/workspace"
        targets = json.loads((data / "rebuild.json").read_bytes())["targets"]
        expected = [dict(read_only=i, no_workspace=42, deny_shared=126, deny_exclusive=126,
                         allow_shared=0, conflict=126, exclusive=0) for i in range(16)]
        expected.append(dict(read_only=16, no_workspace=42, full=126, full_shared=126))
        for name in ("linux-x64", "linux-arm64"):
            report = json.loads((data / name / "mounts.json").read_bytes())
            self.assertEqual(report["controller"], targets[name]["matches"]["knix"])
            self.assertEqual(report["fixture"], targets[name]["matches"]["example.elf"])
            self.assertEqual(report["rows"], expected)

    def test_release_proof_inputs(self):
        data = Path(__file__).resolve().parents[1] / "docs/evidence/ga-dev/provenance"
        report = json.loads((data / "release-proofs.json").read_bytes())
        bundle = json.loads((data / "proof-bundle.json").read_bytes())
        self.assertEqual(report["proof_bundle"], bundle)
        self.assertEqual(report["proof_bundle_sha256"], digest(encode(bundle)))
        self.assertIs(report["dirty"], True)
        for name, checksum in report["auditor_sha256"].items():
            source = data / "proof_bundle.py.txt" if name == "proof_bundle.py" else Path(__file__).with_name(name)
            self.assertEqual(checksum, digest(source.read_bytes().replace(b"\r\n", b"\n")))
        for key, name in (("report", "linux"), ("publication", "publication-linux")):
            self.assertEqual(report["delivery"][key], json.loads(
                (data.parent / "delivery-state" / (name + ".json")).read_bytes()))
        build = json.loads((data / "rebuild.json").read_bytes())
        targets, bindings = {}, {}
        for target in ("linux-x64", "windows-x64"):
            targets[target] = row = dict(build["targets"][target], sources=build["sources"])
            bindings[target] = dict(commit=report["commit"], zip_sha256=row["zip_sha256"],
                                    rebuild_sha256=row["report_sha256"],
                                    dependencies_sha256=digest((data / (target + ".json")).read_bytes()))
        c, exe = bundle["generated"]["windows"], targets["windows-x64"]["matches"]["knix.exe"]
        self.assertEqual(link(targets, bindings, bundle, c, exe), report["packages"])
        for bad_c, bad_exe in (("0"*64, exe), (c, "0"*64)):
            with self.assertRaisesRegex(ValueError, "proof input mismatch"):
                link(targets, bindings, bundle, bad_c, bad_exe)
        for field, value in (("dirty", False), ("sources", {}), ("commit", "0"*40)):
            changed = dict(targets)
            changed["windows-x64"] = {**targets["windows-x64"], field: value}
            with self.assertRaisesRegex(ValueError, "proof input mismatch"):
                link(changed, bindings, bundle, c, exe)

    def test_log_collection(self):
        data = Path(__file__).resolve().parents[1] / "docs/evidence/ga-dev/provenance"
        logs = json.loads(gzip.decompress((data / "solver-logs.json.gz").read_bytes()))
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            report = root / "verified/release-proofs.json"
            report.parent.mkdir()
            report.write_bytes((data / report.name).read_bytes())
            for name, content in logs.items():
                path = (report.parent if name.startswith("workspace-proof/") else root) / name
                path.parent.mkdir(exist_ok=True, parents=True)
                path.write_bytes(content.encode())
            self.assertEqual(collect(report, root), logs)
            path.write_bytes(b"modified")
            with self.assertRaisesRegex(ValueError, "modified"):
                collect(report, root)
            path.unlink()
            with self.assertRaisesRegex(ValueError, "incomplete"):
                collect(report, root)

    def test_solver_archive(self):
        data = Path(__file__).resolve().parents[1] / "docs/evidence/ga-dev/provenance"
        logs = json.loads(gzip.decompress((data / "solver-logs.json.gz").read_bytes()))
        expected = json.loads((data / "release-proofs.json").read_bytes())["log_sha256"]
        self.assertEqual({name: digest(text.encode()) for name, text in logs.items()}, expected)
        self.assertEqual(len(logs), 46)
        checks = covered = mutants = 0
        for name, text in logs.items():
            if text.rstrip().endswith("VERIFICATION SUCCESSFUL"):
                count, = re.findall(r"^\*\* 0 of (\d+) failed ", text, re.M)
                checks += int(count)
            elif text.rstrip().endswith("VERIFICATION FAILED"):
                self.assertRegex(name, r"(negative|wrong_root|wrong_exit|lost-withdrawal)\.log$")
                self.assertIn(": FAILURE", text)
                mutants += 1
            else:
                count, = re.findall(r"^\*\* (\d+) of \1 covered \(100.0%\)", text, re.M)
                covered += int(count)
        self.assertEqual((checks, covered, mutants), (838, 64, 10))

    def test_archived_build(self):
        data = Path(__file__).resolve().parents[1] / "docs/evidence/ga-dev/workspace"
        bundle = json.loads((data / "linux-x64/proof-bundle.json").read_bytes())
        extended = json.loads((data / "linux-x64/proof-bundle-v2.json").read_bytes())
        selection = extended["reports"].pop("selection")
        self.assertEqual(extended, bundle)
        self.assertEqual(selection, json.loads((data / "linux-x64/selection.json").read_bytes()))
        other = json.loads((data / "macos-selection.json").read_bytes())
        self.assertNotEqual(selection.pop("tool"), other.pop("tool"))
        self.assertEqual(selection, other)
        self.assertEqual(selection["sha256"]["controller.c"], bundle["generated"]["linux"])
        self.assertEqual(selection["sha256"]["lock.h"], bundle["reports"]["workspace-proof"]["sha256"]["lock.h"])
        self.assertEqual((selection["checks"], selection["reachable"], selection["wrong_root"]),
                         (38, 5, "counterexample"))
        build = json.loads((data / "rebuild.json").read_bytes())["targets"]["linux-x64"]
        self.assertEqual(bundle["target"], "linux-x64")
        self.assertEqual(bundle["source_sha256"], build["source_sha256"])
        self.assertEqual(bundle["controller"], build["matches"]["knix"])
        reports = bundle["reports"]
        for suite in ("formal", "entry-proof"):
            baseline = json.loads((data.parent / f"linux-{suite}.json").read_bytes())
            self.assertEqual(reports[suite], baseline)
        self.assertEqual(reports["workspace-proof"],
                         json.loads((data / "linux-x64/workspace-proof-v2.json").read_bytes()))
        for group, checks in (("contracts", 434), ("linux", 277)):
            rows = reports["formal"][group]
            self.assertEqual(sum(r["checked"] for r in rows.values()), checks)
        for platform in ("linux", "windows"):
            row = reports["entry-proof"][platform]
            self.assertEqual(row["reachable"], 4)
            self.assertEqual(row["unconditional_entry"], "counterexample")


if __name__ == "__main__":
    unittest.main()
