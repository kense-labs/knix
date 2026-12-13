"""Verify archived operator imports and reject external or ambiguous module files."""
import json
from pathlib import Path
import tempfile
import sys
import unittest
import warnings
import zipfile

from operator_inventory import describe, sha


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from linux_inventory import HOSTS, closure

DATA = Path(__file__).resolve().parents[1] / "docs/evidence/ga-dev/provenance"


def archived(target):
    return json.loads((DATA / "operator" / (target + ".json")).read_bytes())


class OperatorInventory(unittest.TestCase):
    def test_snapshots(self):
        collector = Path(__file__).with_name("operator_inventory.py").read_bytes().replace(b"\r\n", b"\n")
        for target, total in (("macos-arm64", 102), ("linux-arm64", 98), ("linux-x64", 98), ("windows-x64", 99)):
            raw = (DATA / (target + ".json")).read_bytes()
            tool = json.loads(raw)["files"]["knixctl.py"]
            row = archived(target)
            self.assertEqual(row["kind"], "knix-operator-runtime")
            self.assertEqual(row["schema"], 1)
            self.assertEqual(row["target"], target)
            self.assertEqual(row["direct_sha256"], sha(raw))
            self.assertEqual(row["operator_sha256"], tool["sha256"])
            self.assertEqual(row["collector_sha256"], sha(collector))
            self.assertRegex(row["executable_sha256"], r"^[0-9a-f]{64}$")
            self.assertRegex(row["python"], r"^\d+\.\d+\.\d+$")
            self.assertNotRegex(json.dumps(row), r"[/\\]")
            modules = row["modules"]
            self.assertEqual(len(modules), total)
            self.assertEqual(row["startup"], sorted(set(row["startup"])))
            expected = dict(check=(0, None), reject=(2, None), stale=(2, "digest_mismatch"),
                            bad_image=(126, "image_rejected"),
                            sample=(125, "unavailable") if target == "macos-arm64" else (42, "controller_exit"))
            self.assertEqual(row["cases"].keys(), expected.keys())
            for name, case in row["cases"].items():
                self.assertEqual((case["exit"], case["phase"]), expected[name])
                self.assertEqual(case["loaded"], sorted(modules.keys()-set(row["startup"])))
            self.assertTrue(set(row["startup"]) <= modules.keys())
            self.assertTrue(set(tool["imports"]) <= modules.keys())
            for name, module in modules.items():
                self.assertRegex(name, r"^[\w.]+$")
                kind = module["kind"]
                self.assertIn(kind, ("source", "bytecode", "built-in", "frozen", "extension", "zip"))
                keys = {"kind"}
                if kind not in ("built-in", "frozen"):
                    keys.add("sha256")
                    self.assertRegex(module["sha256"], r"^[0-9a-f]{64}$")
                if kind == "zip":
                    keys.add("archive_sha256")
                    self.assertEqual(module["archive_sha256"],
                                     "fb131c0ef7e35cc5250a74c8cd18744bf4115fb8163710711f3758d7df3d1f88")
                self.assertEqual(set(module), keys)

    def test_windows_distribution(self):
        installed, embedded = archived("windows-x64-installed"), archived("windows-x64")
        self.assertEqual({k for k in installed if installed[k] != embedded[k]}, {"cases", "modules", "startup"})
        self.assertEqual(installed["modules"].keys(), embedded["modules"].keys())
        self.assertEqual(set(installed["startup"]) ^ set(embedded["startup"]), {"zlib"})
        self.assertEqual(installed["cases"].keys(), embedded["cases"].keys())
        for name, row in installed["cases"].items():
            self.assertEqual(row, dict(embedded["cases"][name],
                             loaded=sorted(installed["modules"].keys()-set(installed["startup"]))))
        sources = {n for n, v in installed["modules"].items() if v["kind"] == "source"}
        self.assertEqual(len(sources), 47)
        for name, row in installed["modules"].items():
            if name in sources:
                self.assertEqual(embedded["modules"][name]["kind"], "zip")
                self.assertRegex(row["sha256"], r"^[0-9a-f]{64}$")
            else:
                self.assertEqual(row, embedded["modules"][name])

    def test_linux_delta(self):
        x, a = (archived("linux-" + arch)["modules"] for arch in ("x64", "arm64"))
        self.assertEqual(x.keys(), a.keys())
        self.assertEqual({k for k in x if x[k] != a[k]}, {"_bz2", "_hashlib", "_json", "_lzma"})
        for k in x:
            self.assertEqual(x[k]["kind"], a[k]["kind"])

    def test_ubuntu_libraries(self):
        for target, arch, machine, loader in HOSTS.values():
            raw = (DATA / "operator" / (target + ".json")).read_bytes()
            runtime = json.loads(raw)
            report = archived(target + "-elf")
            self.assertEqual(report["kind"], "knix-operator-linux-elf")
            self.assertEqual(report["target"], target)
            self.assertEqual(report["operator_inventory_sha256"], sha(raw))
            hashes = {name: row["sha256"] for name, row in runtime["modules"].items()
                      if row["kind"] == "extension"}
            hashes["python"] = runtime["executable_sha256"]
            programs, libs, packages = (report[k] for k in ("programs", "libraries", "packages"))
            self.assertEqual(hashes, {k: v["sha256"] for k, v in programs.items()})
            self.assertEqual(len(libs), 8)
            self.assertEqual(set(libs), {lib for row in programs.values() for lib in row["resolved"]})
            self.assertEqual(len(packages), 9)
            self.assertEqual(set(packages), {v["package"] for v in [*programs.values(), *libs.values()]})
            for row in [*programs.values(), *libs.values()]:
                self.assertEqual(row["machine"], machine)
                self.assertRegex(row["sha256"], r"^[a-f0-9]{64}$")
                self.assertTrue(row["path"].startswith("/usr/"))
            for name, row in programs.items():
                self.assertEqual(row["loader"], loader if name == "python" else None)
                closure(row, {k: libs[k] for k in row["resolved"]}, loader)
            for pkg in packages.values():
                self.assertEqual(pkg["architecture"], arch)
                self.assertTrue(pkg["version"])
                self.assertEqual(packages[pkg["notice_owner"]]["source"], pkg["source"])
                self.assertRegex(pkg["notice"], r"^/usr/share/doc/[^/]+/copyright$")
                self.assertRegex(pkg["notice_sha256"], r"^[0-9a-f]{64}$")
            with self.assertRaisesRegex(ValueError, "missing transitive dependency"):
                closure(programs["_hashlib"], {}, loader)

    def test_origins(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            lib = root / "lib"
            lib.mkdir()
            f = lib / "file.py"
            f.write_bytes(b"test")
            self.assertEqual(describe(f, {lib}), dict(kind="source", sha256=sha(b"test")))
            with self.assertRaisesRegex(ValueError, "outside"):
                describe(root / "file.py", {lib})
            with self.assertRaisesRegex(ValueError, "third party"):
                describe(lib / "site-packages" / "file.py", {lib})
            path = lib / "python.zip"
            with zipfile.ZipFile(path, "w") as z:
                z.writestr("test.pyc", b"unique")
            self.assertEqual(describe(path / "test.pyc", {lib}), dict(
                kind="zip", sha256=sha(b"unique"), archive_sha256=sha(path.read_bytes())))
            with warnings.catch_warnings(), zipfile.ZipFile(path, "a") as z:
                warnings.simplefilter("ignore", UserWarning)
                z.writestr("test.pyc", b"ambiguous")
            with self.assertRaisesRegex(ValueError, "ambiguous"):
                describe(path / "test.pyc", {lib})


if __name__ == "__main__":
    unittest.main()
