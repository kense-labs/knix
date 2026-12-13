"""Exercise diagnostics on the built binary, including redaction and legacy output."""
import hashlib
import json
from pathlib import Path
import platform
import struct
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1]).resolve(strict=True)
system = platform.system()


def invoke(*args, status=0):
    result = subprocess.run([binary, *args], capture_output=True, timeout=15)
    if result.returncode != status or result.stderr or b"private-test" in result.stdout:
        raise RuntimeError(result)
    return result.stdout


def data(*args, status=0):
    result = json.loads(invoke(*args, status=status))
    if result["schema"] != 1:
        raise ValueError(result)
    return result


if not __debug__:
    raise RuntimeError("diagnostics tests require assertions")
version = data("version", "--json")
assert version["name"] == "knix" and version["version"]
doctor = data("doctor", "--json")
assert doctor["host"] == {"Darwin": "macos", "Windows": "windows", "Linux": "linux"}[system]
assert doctor["execution"] == (system != "Darwin" or platform.machine() == "arm64")
if doctor["execution"]:
    assert doctor["machine"] == (183 if platform.machine() in ("aarch64", "arm64") else 62)
    assert doctor["runtime_probe"] is False
with tempfile.TemporaryDirectory(prefix="private-test ") as tmp:
    path = Path(tmp) / "private-test.elf"
    missing = data("inspect", "--json", path, status=2)
    assert missing["error"] == "read_failed"
    path.write_bytes(b"invalid image")
    malformed = data("inspect", "--json", path, status=2)
    assert malformed["error"] == "elf_rejected"
    inspected = []
    for machine in (62, 183):
        header = b"\x7fELF\x02\x01\x01" + bytes(9)
        header += struct.pack("<HHIQQQIHHHHHH", 2, machine, 1, 0x400078, 64, 0, 0, 64, 56, 1, 0, 0, 0)
        header += struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0, 124, 4096, 4096)
        path.write_bytes(header + bytes(4))
        inspected.append(data("inspect", "--json", path))
        assert inspected[-1] == dict(schema=1, machine=machine, entry=0x400078,
                                                      segments=1, mapped_bytes=4096)
        assert invoke("inspect", path).startswith(b"entry=4194424 segments=1 mapped_bytes=4096")
if "--evidence" in sys.argv:
    receipt = dict(controller=hashlib.sha256(binary.read_bytes()).hexdigest(), version=version, doctor=doctor,
                   missing=missing, malformed=malformed, inspected=inspected)
    print("diagnostics evidence", json.dumps(receipt, sort_keys=True))
print("diagnostics passed", doctor)
