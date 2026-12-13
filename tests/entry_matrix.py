"""Exercise each executable segment position at every supported ELF plan length."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile


def image(machine, n, chosen, pc):
    data = bytearray(b"\x7fELF\x02\x01\x01" + bytes(9))
    data.extend(struct.pack("<HHIQQQIHHHHHH", 2, machine, 1, pc, 64, 0, 0, 64, 56, n, 0, 0, 0))
    for i in range(n):
        flags = 5 if i == chosen else 4
        data.extend(struct.pack("<IIQQQQQQ", 1, flags, 0, 0x400000 + i * 4096, 0, 0, 2048, 4096))
    return data


def verify(binary, path):
    transcript = hashlib.sha256()
    counts = {}
    for machine in (62, 183):
        accepted = rejected = 0
        for n in range(1, 33):
            for i in range(n):
                start = 0x400000 + i * 4096
                # A different, read-only segment must never confer execute permission.
                other = 0x400000 + ((i + 1) % n) * 4096
                probes = [(start, True), (start + 2047, True), (start - 1, False), (start + 2048, False)]
                if n > 1:
                    probes.append((other, False))
                for pc, ok in probes:
                    raw = image(machine, n, i, pc)
                    path.write_bytes(raw)
                    result = subprocess.run([binary, "inspect", "--json", path], capture_output=True, timeout=15)
                    expected = (dict(schema=1, entry=pc, machine=machine, segments=n, mapped_bytes=4096*n)
                                if ok else dict(schema=1, error="elf_rejected", code=1))
                    if (result.returncode != (0 if ok else 2) or result.stderr or
                            json.loads(result.stdout) != expected):
                        raise RuntimeError((machine, n, i, pc, expected, result))
                    transcript.update(hashlib.sha256(raw).digest())
                    transcript.update(json.dumps(expected, sort_keys=True).encode())
                    accepted += int(ok)
                    rejected += int(not ok)
        counts[str(machine)] = dict(accepted=accepted, rejected=rejected)
    return dict(schema=1, controller=hashlib.sha256(binary.read_bytes()).hexdigest(), counts=counts,
                transcript=transcript.hexdigest())


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(verify(Path(sys.argv[1]).resolve(), Path(tmp) / "test.elf"), sort_keys=True))
