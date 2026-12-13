"""Exercise bounded file reads and rejection of non-regular inputs."""

import os
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory


def check_cli(executable, directory, special):
    source = directory / "image.elf"
    identity = b"\x7fELF\x02\x01\x01" + bytes(9)
    header = struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, 0x400078, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    segment = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0, 128, 4096, 4096)
    source.write_bytes(identity + header + segment + bytes(8))
    paths = [source]
    if os.name != "nt":
        resolved = directory / "linked-image.elf"
        resolved.symlink_to(source)
        paths.append(resolved)

    for path in paths:
        result = subprocess.run([executable, "inspect", path], capture_output=True, timeout=5)
        assert (result.returncode, result.stdout, result.stderr) == (
            0, b"entry=4194424 segments=1 mapped_bytes=4096\n", b"",
        ), result
    for path in (directory, special, directory / "missing.elf"):
        result = subprocess.run([executable, "inspect", path], capture_output=True, timeout=5)
        assert (result.returncode, result.stdout, result.stderr) == (
            2, b"", b"knix: cannot read ELF image\n",
        ), result
    if sys.platform == "darwin":
        result = subprocess.run([executable, "run", "--", source], capture_output=True, timeout=5)
        if os.uname().machine == "arm64":
            assert (result.returncode, result.stdout, result.stderr) == (
                126, b"", b"knix: invalid or forbidden AArch64 ELF image\n",
            ), result
        else:
            assert (result.returncode, result.stdout, result.stderr) == (
                125, b"", b"knix: no supported guest execution backend is available\n",
            ), result


with TemporaryDirectory(prefix="knix-host-files-") as temporary:
    directory = Path(temporary)
    source = directory / "pattern.bin"
    source.write_bytes(bytes((i * 37 + i // 251) % 256 for i in range(150003)))
    empty = directory / "empty.bin"
    empty.touch()
    if os.name == "nt":
        special = "NUL"
    else:
        special = directory / "fifo"
        os.mkfifo(special)

    subprocess.run([sys.argv[1], source, empty, directory, special], check=True, timeout=8)
    if len(sys.argv) == 3:
        check_cli(sys.argv[2], directory, special)
