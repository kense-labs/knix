"""Validate archived delivery identities and exercise the local compiler cache checks."""
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from compiler_inventory import parse_pins, pins, sha
from delivery import encode
from windows_inventory import classify, public_modules
from linux_inventory import HOSTS, closure, closure_for_roots, resolved
from runtime_inventory import elf, macho, mapped, pe, region

DATA = ROOT / "docs/evidence/ga-dev/provenance"


def load(name):
    return json.loads((DATA / name).read_bytes())


class Provenance(unittest.TestCase):
    def test_current_pins(self):
        source = (ROOT / "scripts/toolchain.sh").read_text()
        current = pins()
        self.assertEqual(set(current), {"Darwin/arm64", "Darwin/x86_64", "Linux/aarch64", "Linux/x86_64"})
        self.assertTrue(current["Darwin/x86_64"]["name"].endswith("-macos-x64"))
        for bad in (source.replace("Darwin/x86_64)", "Darwin/arm64)"),
                    source.replace("compiler_digest=", "missing=", 1),
                    source.replace(current["Darwin/x86_64"]["archive_sha256"],
                                   current["Linux/aarch64"]["archive_sha256"])):
            with self.assertRaises(ValueError):
                parse_pins(bad)

    def test_compiler_cache(self):
        name = pins()[platform.system() + "/" + platform.machine()]["name"]
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp)
            binary = cache / name / "k"
            binary.parent.mkdir()
            binary.write_text("#!/bin/sh\ntouch \"$KNIX_TOOLCHAIN_CACHE/executed\"\n")
            binary.chmod(0o755)
            env = dict(os.environ, KNIX_K="", KNIX_USE_PINNED_TOOLCHAIN="1", KNIX_TOOLCHAIN_CACHE=tmp)
            def rejected(message):
                result = subprocess.run(["sh", ROOT / "scripts/toolchain.sh"], env=env, capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
                self.assertFalse((cache / "executed").exists())
            rejected(b"compiler digest mismatch")
            binary.unlink()
            archive = cache / "bad.tar.gz"
            archive.write_bytes(b"not an archive")
            env["KNIX_K_ARCHIVE"] = str(archive)
            rejected(b"archive digest mismatch")

    def test_archives(self):
        records = load("rebuild.json")
        earlier = load("../workspace/rebuild.json")
        self.assertEqual(set(records["targets"]), {"linux-x64", "linux-arm64", "windows-x64", "macos-arm64"})
        self.assertEqual(set(records["sources"]), set(earlier["sources"]))
        self.assertEqual([k for k, v in records["sources"].items() if earlier["sources"][k] != v],
                         ["scripts/toolchain.sh"])
        compilers = load("compiler.json")
        # These archived builds used the three K 0.4.1 distributions.
        self.assertEqual(set(compilers), {"Darwin/arm64", "Linux/aarch64", "Linux/x86_64"})
        self.assertTrue(all(pin["name"].startswith("klang-v0.4.1-") for pin in compilers.values()))
        for target, row in records["targets"].items():
            deps = load(target + ".json")
            self.assertEqual(deps["target"], target)
            self.assertEqual(row["zip_sha256"], earlier["targets"][target]["zip_sha256"])
            self.assertEqual(row["matches"], earlier["targets"][target]["matches"])
            host = "/".join(row["host"])
            self.assertEqual(deps["compiler"], {key: compilers[host][key]
                                                for key in ("name", "compiler_sha256", "archive_sha256")})
            self.assertEqual(compilers[host]["compiler_sha256"], row["tools"]["k"]["sha256"])
            self.assertEqual(compilers[host]["archive_sha256"], deps["compiler"]["archive_sha256"])
            self.assertTrue({"LICENSE", "NOTICE"} <= compilers[host]["notices"].keys())
            self.assertEqual(deps["source_sha256"], sha(encode(records["sources"])))
            for field in ("commit", "source_sha256", "zip_sha256", "sbom_sha256"):
                self.assertEqual(row[field], deps[field])
            digest = row.pop("report_sha256")
            self.assertEqual(sha(encode(dict(row, sources=records["sources"]))), digest)
            self.assertEqual(deps["rebuild_sha256"], digest)
            self.assertEqual(set(deps["files"]), (set(row["matches"]) - {"README.md"}) | {"example.elf"})
            for name, item in deps["files"].items():
                if name in row["matches"]:
                    self.assertEqual(item["sha256"], row["matches"][name])
            sample = deps["files"]["example.elf"]
            self.assertEqual(sample["machine"], 183 if target == "linux-arm64" else 62)
            self.assertEqual(sample["imports"], [])
            self.assertIsNone(sample["loader"])
        self.assertEqual(load("windows-x64.json")["files"]["example.elf"],
                         load("linux-x64.json")["files"]["example.elf"])

    def test_windows_host_modules(self):
        record = load("host-windows-x64.json")
        direct = (DATA / "windows-x64.json").read_bytes()
        entry = json.loads(direct)["files"]["knix.exe"]
        trace = json.loads((DATA.parent / "windows-phases/trace.jsonl").read_text().splitlines()[0])
        self.assertEqual(record["direct_sha256"], sha(direct))
        self.assertEqual(record["controller"], entry["sha256"])
        self.assertEqual(record["stage"], "complete")
        self.assertEqual(record["workers"], 2)
        self.assertEqual((record["schema"], record["kind"]), (1, "knix-windows-controller-modules"))
        for field in ("fixture", "system", "controller"):
            self.assertEqual(record[field], trace[field])
        modules = record["modules"]
        self.assertEqual(len(modules), 32)
        self.assertEqual(record["groups"], classify(entry, modules))
        self.assertEqual(len(record["groups"]["review_external"]), 2)
        for name, row in modules.items():
            self.assertIs(type(row["system32"]), bool)
            self.assertRegex(row["sha256"], r"^[0-9a-f]{64}$")
            self.assertRegex(name, r"^[a-z0-9_.-]+\.dll$" if row["system32"] else r"^external-[a-f0-9]{64}$")

    def test_windows_module_binding(self):
        entry = load("windows-x64.json")["files"]["knix.exe"]
        modules = {name: dict(system32=True) for name in ("kernel32.dll", "ntdll.dll", "ucrtbase.dll")}
        modules["local.dll"] = dict(system32=False)
        safe = public_modules(entry, modules)
        self.assertNotIn("local.dll", safe)
        self.assertEqual(classify(entry, safe)["review_external"], ["external-" + sha(b"local.dll")])
        modules["kernel32.dll"]["system32"] = False
        with self.assertRaisesRegex(ValueError, "outside System32"):
            public_modules(entry, modules)
        del modules["kernel32.dll"]
        with self.assertRaisesRegex(ValueError, "missing imported DLL"):
            classify(entry, modules)

    def test_linux_host_libraries(self):
        for target, arch, machine, loader in HOSTS.values():
            record = load(target.replace("linux-", "host-") + ".json")
            direct = (DATA / (target + ".json")).read_bytes()
            self.assertEqual(record["direct_sha256"], sha(direct))
            self.assertEqual((record["schema"], record["kind"], record["target"]),
                             (1, "knix-linux-host-elf", target))
            package = record["package"]
            self.assertEqual(package["name"], "libc6:" + arch)
            self.assertEqual(package["source"], "glibc")
            self.assertRegex(package["version"], r"^2\.39-0ubuntu8\.\d+$")
            self.assertEqual(package["notice"], "/usr/share/doc/libc6/copyright")
            self.assertRegex(package["notice_sha256"], r"^[a-f0-9]{64}$")
            libs = record["libraries"]
            linker = Path(loader).name
            self.assertEqual(set(libs), {"libc.so.6", linker})
            self.assertEqual(libs["libc.so.6"]["imports"], [linker])
            self.assertEqual(libs[linker]["imports"], [])
            for name, node in libs.items():
                self.assertEqual((node["machine"], node["format"]), (machine, "ELF64"))
                prefix = "x86_64" if arch == "amd64" else "aarch64"
                self.assertEqual(node["path"], f"/usr/lib/{prefix}-linux-gnu/{name}")
                self.assertRegex(node["sha256"], r"^[a-f0-9]{64}$")
            self.assertEqual(set(record["roots"]), {"knix", "knix-bootstrap"})
            for name, root in record["roots"].items():
                self.assertEqual(root, json.loads(direct)["files"][name])
                closure(root, libs, loader)

    def test_linux_controller_only_library(self):
        record = load("host-x64.json")
        controller, worker = (record["roots"][n] for n in ("knix", "knix-bootstrap"))
        loader = controller["loader"]
        controller = dict(controller, imports=controller["imports"] + ["libm.so.6"])
        libs = dict(record["libraries"], **{"libm.so.6": dict(imports=["libc.so.6"], loader=None)})
        closure_for_roots([controller, worker], libs, loader)
        with self.assertRaisesRegex(ValueError, "missing transitive dependency"):
            closure_for_roots([controller, worker], record["libraries"], loader)
        with self.assertRaisesRegex(ValueError, "unexplained loaded library"):
            closure_for_roots([controller, worker], dict(libs, extra=libs["libc.so.6"]), loader)
        with self.assertRaisesRegex(ValueError, "unexplained loaded library"):
            closure(worker, libs, loader)

    def test_linux_dependency_mismatch(self):
        record = load("host-x64.json")
        root, libs = record["roots"]["knix"], record["libraries"]
        loader = root["loader"]
        for bad in ({}, dict(libs, extra=libs["libc.so.6"]),
                    dict(libs, **{"libc.so.6": dict(libs["libc.so.6"], imports=["missing"])})):
            with self.assertRaises(ValueError):
                closure(root, bad, loader)
        with self.assertRaisesRegex(ValueError, "unexpected interpreter"):
            closure(root, libs, HOSTS["aarch64"][3])
        for line in ("libc.so.6 => not found", "libc.so.6 => ./libc.so.6 (0x1)",
                     "libc.so.6 => /lib/libx.so (0x1)"):
            with self.assertRaises(ValueError):
                resolved(line, loader)
        with tempfile.TemporaryDirectory() as tmp:
            lib = Path(tmp) / "libc.so.6"
            lib.touch()
            line = f"libc.so.6 => {lib} (0x1)\n"
            self.assertEqual(resolved(line, loader), {lib.name: str(lib.resolve())})
            with self.assertRaisesRegex(ValueError, "duplicate"):
                resolved(line * 2, loader)

    def test_rebound_proofs(self):
        previous = load("../workspace/linux-x64/proof-bundle-v2.json")
        current = load("proof-bundle.json")
        source = load("rebuild.json")["targets"]["linux-x64"]["source_sha256"]
        self.assertNotEqual(previous["source_sha256"], source)
        self.assertEqual(current, dict(previous, source_sha256=source))

    def test_reject_invalid_tables(self):
        for function, args in ((elf, (bytes(64), 62)), (pe, (bytes(128),)), (macho, (bytes(32),)),
                               (mapped, ([(1, 0, 10), (1, 5, 10)], 1, 3)),
                               (region, (bytes(16), 15, 2))):
            with self.subTest(function=function.__name__), self.assertRaises(ValueError):
                function(*args)


if __name__ == "__main__":
    unittest.main()
