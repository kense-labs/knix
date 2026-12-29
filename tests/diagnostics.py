"""Exercise diagnostics on the built binary, including redaction and legacy output."""
import hashlib
import json
from pathlib import Path
import platform
import struct
import subprocess
import sys
import tempfile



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


def check_macos(doctor, machine):
    assert doctor["schema"] == 1 and doctor["host"] == "macos"
    if machine == 0:
        assert doctor["backend"] == "inspect-only" and doctor["execution"] is False
        return
    assert doctor["machine"] == machine and doctor["execution"] is True
    assert doctor["runtime_probe"] is False
    if machine == 62:
        assert doctor["experimental"] is True and doctor["backend"] == "seatbelt-x86_64-sfi"
        assert doctor["page_size"] == 4096 and doctor["interpreter"] is True and doctor["network"] is False
    else:
        assert machine == 183 and doctor["backend"] == "seatbelt-aarch64"
        assert doctor["page_size"] == 16384 and doctor["exact_host_pins"] is True
        assert doctor.get("experimental", False) is False


if not __debug__:
    raise RuntimeError("diagnostics tests require assertions")
if sys.argv[1] == "--matrix":
    intel, arm, inspect = map(json.loads, Path(sys.argv[2]).read_bytes().splitlines())
    check_macos(intel, 62)
    check_macos(arm, 183)
    check_macos(inspect, 0)
    print("macOS diagnostics matrix passed")
    sys.exit(0)

binary = Path(sys.argv[1]).resolve(strict=True)
system = platform.system()
version = data("version", "--json")
assert version["name"] == "knix" and version["version"]
doctor = data("doctor", "--json")
assert doctor["host"] == {"Darwin": "macos", "Windows": "windows", "Linux": "linux"}[system]
if system == "Darwin":
    # The thin Mach-O built by Make can run under Rosetta with native Python.
    with binary.open("rb") as stream:
        magic, cpu = struct.unpack("<II", stream.read(8))
    assert magic == 0xFEEDFACF
    check_macos(doctor, {0x01000007: 62, 0x0100000C: 183}[cpu])
else:
    assert doctor["execution"] is True
    assert doctor["machine"] == (183 if system == "Linux" and platform.machine() in ("aarch64", "arm64") else 62)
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
