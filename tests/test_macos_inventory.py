"""Recheck archived dyld observations and verify graph and trace rejection cases."""
import json
from pathlib import Path
import struct
import sys
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from macos_inventory import closure, image, load_missing, sha, trace

DATA = ROOT / "docs/evidence/ga-dev/provenance"


class MacInventory(unittest.TestCase):
    def test_archived(self):
        raw = (DATA / "macos-arm64.json").read_bytes()
        root = json.loads(raw)["files"]["knix"]
        record = json.loads((DATA / "host-macos-arm64.json").read_bytes())
        self.assertEqual(record["kind"], "knix-macos-dyld")
        self.assertEqual(record["target"], "macos-arm64")
        self.assertEqual(record["direct_sha256"], sha(raw))
        self.assertEqual(record["controller"], root["sha256"])
        self.assertEqual(record["os_build"], "26B131")
        for key in ("shared_cache_uuid", "uuid"):
            self.assertEqual(str(uuid.UUID(record[key])).upper(), record[key])
        libs = record["libraries"]
        identities = {}
        for name, row in libs.items():
            self.assertEqual(row["install"]["name"], name)
            self.assertRegex(row["install"]["version"], r"^\d+\.\d+\.\d+$")
            identities[name] = str(uuid.UUID(row["uuid"])).upper()
        self.assertEqual(len(identities), 80)
        digest = sha(json.dumps(identities, sort_keys=True).encode())
        self.assertEqual(record["cases"], dict.fromkeys(("version", "sample", "reject"), digest))
        graph = closure(root, libs)
        self.assertEqual(record["graph"], graph)
        self.assertEqual(len(graph["reachable"]), 45)
        self.assertEqual(set(graph["observed_only"]), {"/usr/lib/libsharedcache.dylib"} |
                         {f"/usr/lib/objc/libobjcMsgSend{i}.dylib" for i in range(1, 35)})
        self.assertEqual(graph["unloaded_weak"], {"/usr/lib/libobjc.A.dylib": ["/usr/lib/libobjc-env.dylib"]})

    def test_cycles_and_required_edges(self):
        root = dict(imports=["a"])
        libs = dict(a=dict(imports=["b"], weak=[]), b=dict(imports=["a", "c"], weak=["c"]))
        self.assertEqual(closure(root, libs)["reachable"], ["a", "b"])
        libs["b"]["weak"] = []
        with self.assertRaisesRegex(ValueError, "missing required"):
            closure(root, libs)
        with self.assertRaisesRegex(ValueError, "missing direct"):
            closure(root, {})
        with self.assertRaisesRegex(ValueError, "unknown weak"):
            closure(root, dict(a=dict(imports=[], weak=["b"])))

    def test_trace(self):
        uid = str(uuid.uuid4()).upper()
        first = f"dyld[7]: <{uid}> /tmp/a b/knix"
        second = f"dyld[7]: <{uid}> /usr/lib/a.dylib"
        framework_name = "/System/Library/PrivateFrameworks/XPCSupport.framework/Versions/A/XPCSupport"
        framework = f"dyld[7]: <{uid}> {framework_name}"
        nested_name = "/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/FSEvents.framework/Versions/A/FSEvents"
        nested = f"dyld[7]: <{uid}> {nested_name}"
        direct_name = "/System/Library/PrivateFrameworks/FontServices.framework/libFontParser.dylib"
        direct = f"dyld[7]: <{uid}> {direct_name}"
        library_name = "/System/Library/Frameworks/Accelerate.framework/Versions/A/Frameworks/vImage.framework/Versions/A/Libraries/libCGInterfaces.dylib"
        library = f"dyld[7]: <{uid}> {library_name}"
        def parse(lines):
            return trace("\n".join(lines), "/tmp/a b/knix", uid)
        self.assertEqual(parse([first, second]), {"/usr/lib/a.dylib": uid})
        self.assertEqual(parse([first, framework]), {framework_name: uid})
        self.assertEqual(parse([first, nested]), {nested_name: uid})
        self.assertEqual(parse([first, direct]), {direct_name: uid})
        self.assertEqual(parse([first, library]), {library_name: uid})
        delayed = "dyld[7]: move loaded to delayed: XPCSupport"
        loaded = "dyld[7]: move delayed to loaded: XPCSupport"
        self.assertEqual(parse([delayed, first, framework, loaded]), {framework_name: uid})
        for lines in ([first, delayed], [first, second, delayed.replace("[7]", "[8]")],
                      [first, second, delayed.replace("XPCSupport", "/tmp/other")],
                      [first], [first, second, second], [first, "unexpected stderr"],
                      [first, second.replace("[7]", "[8]")], [second, first],
                      [first, second.replace("/usr/lib/", "/usr/lib/../")],
                      [first, framework.replace("/Versions/A/", "/Versions/../")],
                      [first, framework.replace("PrivateFrameworks", "Other")]):
            with self.assertRaises(ValueError):
                parse(lines)

    def test_missing_images(self):
        system = "/usr/lib/libSystem.B.dylib"
        framework = "/System/Library/PrivateFrameworks/XPCSupport.framework/Versions/A/XPCSupport"
        paths = {system: "a", framework: "b"}
        cache = {name.encode() for name in paths}
        opened = []
        handles = load_missing(paths, {system}, cache.__contains__, lambda name: opened.append(name) or name)
        self.assertEqual(opened, [framework])
        self.assertEqual(handles, [framework])
        for extra in ("/usr/lib/not-cached.dylib", "/tmp/other.dylib", "/usr/lib/../other.dylib"):
            with self.assertRaisesRegex(ValueError, "not a system cache image"):
                load_missing({**paths, extra: "c"}, set(), cache.__contains__, opened.append)
        self.assertEqual(opened, [framework])

    def test_load_commands(self):
        uid = uuid.uuid4()
        command = struct.pack("<II", 0x1b, 24) + uid.bytes
        def parse(extra, count=2):
            header = struct.pack("<8I", 0xfeedfacf, 0x100000c, 0, 2, count, len(command+extra), 0, 0)
            return image(header + command + extra, 2)
        self.assertEqual(parse(b"", 1)["uuid"], str(uid).upper())
        self.assertEqual(parse(struct.pack("<7I", 12, 32, 28, 0x1a741800, 0, 0, 1) + b"lib\0")["weak"], ["lib"])
        for extra in (command, bytes(8), struct.pack("<II", 12, 32), struct.pack("<II", 12, 9) + b"x"):
            with self.assertRaises(ValueError):
                parse(extra)


if __name__ == "__main__":
    unittest.main()
