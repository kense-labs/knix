"""Measure pilot collector allocations for a deterministic binary stdout workload on Linux."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import tracemalloc

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import ga_pilot
from package_smoke import stage
from qualification import require


def cold_sample():
    # Run in a fresh interpreter with no sampler modules imported by the driver.
    spec = dict(image="/usr/bin/python3", timeout_ms=30000,
                run=["-I", "-B", "-c", "import sys; sys.stdout.buffer.write(bytes(65537))"])
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        try:
            row = ga_pilot.execute(spec, None, "native", work, "run", ga_pilot.contents(work))
        except ValueError as exc:
            if str(exc) != "task too short for an RSS observation":
                raise
            return 0
        require(row["stdout"] == sha256(bytes(65537)).hexdigest(), "cold output mismatch")
        return row["rss_samples"]


def trial(binary, work, mode, blocks):
    # A partial trailing block and every byte value exercise binary output handling.
    code = ("import sys,time\n"
            "block = bytes(range(256))*256\n"
            f"for i in range({blocks}): sys.stdout.buffer.write(block)\n"
            "sys.stdout.buffer.write(block[:17])\n"
            "time.sleep(0.05)")
    spec = dict(image="/usr/bin/python3", run=["-I", "-B", "-S", "-c", code],
                libraries=[p for p in ("/usr", "/lib", "/lib64") if Path(p).is_dir()], timeout_ms=30000)
    initial = ga_pilot.contents(work)
    block = bytes(range(256)) * 256
    expected = sha256()
    for _ in range(blocks):
        expected.update(block)
    expected.update(block[:17])
    tracemalloc.start()
    try:
        row = ga_pilot.execute(spec, binary, mode, work, "run", initial)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    require(row["stdout"] == expected.hexdigest() and row["stderr"] == sha256(b"").hexdigest()
            and row["workspace"] == initial, "pilot output mismatch")
    return dict(mode=mode, stdout_bytes=blocks * len(block) + 17,
                stdout_sha256=row["stdout"], collector_peak_traced_bytes=peak)


def measure(package):
    import psutil
    from concurrency import descendants  # Load sampler dependencies before measuring.
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        binary, _ = stage(package, root / "install")
        rows = []
        for blocks, mode in [(48, m) for m in ga_pilot.MODES] + [(1024, "native")]:
            work = root / (mode + str(blocks))
            work.mkdir()
            rows.append(trial(binary, work, mode, blocks))
    samples = [int(subprocess.check_output([sys.executable, __file__, "--cold-sample"], timeout=50))
               for _ in range(20)]
    return dict(schema=1, scope="COLLECTOR_ONLY", platform=platform.machine(), python=platform.python_version(),
                native_cold_rss_samples=samples,
                psutil=psutil.__version__, pilot_sha256=ga_pilot.digest(Path(ga_pilot.__file__)),
                package_sha256=ga_pilot.digest(next(package.glob("*.zip"))), rows=rows)


if __name__ == "__main__":
    if sys.argv[1:] == ["--cold-sample"]:
        print(cold_sample())
        raise SystemExit(0)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path)
    parser.add_argument("out", type=Path)
    args = parser.parse_args()
    result = measure(args.package.resolve())
    with args.out.open("x") as f:
        print(json.dumps(result, indent=2, sort_keys=True), file=f)
