"""Exercise bounded file reads and rejection of non-regular inputs."""

import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory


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
