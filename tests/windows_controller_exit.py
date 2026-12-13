"""Check Job Object cleanup after abrupt exit of our own test controller."""
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

from o23_lifecycle import check_exclusive_file, wait_ready


def run(suite):
    import psutil

    with TemporaryDirectory(prefix="knix-controller-") as temp:
        work = Path(temp)
        image = work / "o23-child.bin"
        # The timeout case waits indefinitely for a guest child holding a file.
        command = [suite / "knix.exe", "run", "--timeout", "60000", "--rw", work,
                   "--cwd", "/work", "--", suite / "o23-lifecycle-x86-64.elf", "timeout"]
        with subprocess.Popen(command, cwd=work) as controller:
            try:
                wait_ready(controller, work / "o23-ready")
                if image.read_bytes() != b"child-held\n":
                    raise RuntimeError("missing guest child write")
                children = psutil.Process(controller.pid).children(recursive=True)
                if not any(child.name().lower() == "knix.exe" for child in children):
                    raise RuntimeError("no live Knix worker")
                if controller.poll() is not None:
                    raise RuntimeError("early controller exit")
                start = time.monotonic()
                controller.kill()
                controller.wait(timeout=3)
                _, alive = psutil.wait_procs(children, timeout=3)
                if alive:
                    raise RuntimeError(f"descendants survived controller exit: {alive}")
                check_exclusive_file(image)
                print(json.dumps(dict(controller=controller.pid, descendants=[p.pid for p in children],
                                      seconds=time.monotonic() - start, exclusive_reopen=True)))
            finally:
                if controller.poll() is None:
                    controller.kill()
                    controller.wait(timeout=3)


if __name__ == "__main__":
    if os.name != "nt" or not __debug__:
        raise SystemExit("use Windows Python with assertions enabled")
    run(Path(sys.argv[1]).resolve(strict=True))
