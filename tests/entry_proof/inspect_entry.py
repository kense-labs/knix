"""Exercise the public inspect path with synthetic, non-executed ELF headers."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile


def check(binary, path, machine, n, pc, executable, accept):
    header = b"\x7fELF\x02\x01\x01" + bytes(9)
    header += struct.pack("<HHIQQQIHHHHHH", 2, machine, 1, pc, 64, 0, 0, 64, 56, n, 0, 0, 0)
    for index in range(n):
        # Only the last mapping may execute. Its last byte is inside a partial page.
        mode = 5 if index == n-1 and executable else 4
        header += struct.pack("<IIQQQQQQ", 1, mode, 0, 0x400000 + index * 4096, 0, 0, 2048, 4096)
    path.write_bytes(header)
    result = subprocess.run([binary, "inspect", "--json", path], capture_output=True, timeout=15)
    expected = (dict(schema=1, entry=pc, machine=machine, segments=n, mapped_bytes=4096*n)
                if accept else dict(schema=1, error="elf_rejected", code=1))
    if result.returncode != (0 if accept else 2) or result.stderr or json.loads(result.stdout) != expected:
        raise RuntimeError((machine, n, pc, executable, expected, result))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        for machine in (62, 183):
            for n in (1, 32):
                start = 0x400000 + (n-1)*4096
                for delta, execute, ok in ((-1, True, False), (0, True, True), (2047, True, True),
                                           (2048, True, False), (0, False, False)):
                    check(Path(sys.argv[1]).resolve(), Path(temp)/"test.elf", machine, n,
                          start+delta, execute, ok)
    print("20 ELF entry boundary cases passed")
