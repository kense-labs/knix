"""Compare the previous and current Linux controllers on identical writable jobs."""
import argparse
import json
from pathlib import Path
import platform
import subprocess
import tempfile
import time

from launch import batch, sha, stage

MODES = ("baseline", "standard", "exclusive")
WIDTHS = (1, 8, 32, 64)


def rotate(index):
    offset = index % len(MODES)
    return MODES[offset:] + MODES[:offset]


def launch(binary, sample, mode):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        source = root / "input"
        source.write_bytes(b"knix")
        work = root / "work"
        work.mkdir()
        flag = "--rw-exclusive" if mode == "exclusive" else "--rw"
        command = [binary, "run", "--ro", "/input", source, flag, work, "--", sample]
        start = time.perf_counter_ns()
        child = subprocess.run(command, capture_output=True, timeout=15)
        elapsed = time.perf_counter_ns()-start
        if (child.returncode != 0 or child.stdout != b"hello from knix\n" or child.stderr
                or source.read_bytes() != b"knix" or list(work.iterdir()) != [work / "result"]
                or (work / "result").read_bytes() != b"knix"):
            raise ValueError("bad writable job")
        return dict(elapsed_ns=elapsed, exit=child.returncode, output_ok=True)


def measure(args, root, journal):
    def save(**fields):
        print(json.dumps(fields), file=journal, flush=True)

    binaries, identities = {}, {}
    for name, directory in (("baseline", args.previous), ("standard", args.current)):
        archive, = directory.glob("*.zip")
        binary, manifest = stage(directory, root / name)
        binaries[name] = binary
        identities[name] = dict(zip=sha(archive), target=manifest["target"],
                                binaries={n: sha(binary.with_name(n)) for n in ("knix", "knix-bootstrap")})
    binaries["exclusive"] = binaries["standard"]
    sample = binaries["standard"].with_name("example.elf")
    fixture = args.fixture.resolve(strict=True)
    save(schema=1, system=platform.system(), arch=platform.machine(),
         inputs=identities, sample=sha(sample), fixture=sha(fixture))
    for group in range(20 if args.repeat64 else 3):
        for pair in range(0 if args.repeat64 else 106):
            for mode in rotate(group+pair):
                row = dict(group=group, pair=pair, mode=mode, warmup=pair < 5)
                try:
                    row.update(launch(binaries[mode], sample, mode))
                except Exception as exc:
                    save(**row, error=type(exc).__name__)
                    raise
                save(**row)
        for repeat in range(1 if args.repeat64 else 3):
            for index, width in enumerate((64,) if args.repeat64 else WIDTHS):
                for mode in rotate(group+repeat+index):
                    row = dict(group=group, repeat=repeat, width=width, mode=mode)
                    try:
                        with tempfile.TemporaryDirectory() as tmp:
                            batch(Path(tmp), binaries[mode], fixture, width, row, exclusive=mode == "exclusive")
                    except Exception as exc:
                        save(**row, error=type(exc).__name__)
                        raise
                    save(**row)
        print("group", group, "complete", flush=True)
    if sha(sample) != manifest["files"]["example.elf"]:
        raise ValueError("sample changed")
    for name, entry in identities.items():
        for key, digest in entry["binaries"].items():
            if sha(binaries[name].with_name(key)) != digest:
                raise ValueError("binary changed")
    save(status="COMPLETE", fixture=sha(fixture))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("previous", "current", "fixture", "output"):
        parser.add_argument(arg, type=Path)
    parser.add_argument("--repeat64", action="store_true", help="twenty additional rotating 64-way trials")
    options = parser.parse_args()
    with options.output.open("x") as stream, tempfile.TemporaryDirectory() as work:
        measure(options, Path(work), stream)
