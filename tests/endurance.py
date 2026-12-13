"""Seven days of periodic overlapping jobs with a fixed set of executables."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time

from concurrency import batch


def run(binary, fixture, report, minutes, exclusive=False):
    inputs = [binary, fixture]
    if os.name != "nt":
        inputs.append(binary.with_name("knix-bootstrap"))

    def hashes():
        return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs}

    baseline = hashes()
    start = time.monotonic()
    for minute in range(minutes + 1):
        scheduled = start + minute * 60
        time.sleep(max(0, scheduled - time.monotonic()))
        row = dict(minute=minute, status="FAIL", width=8, start=time.monotonic() - start)
        try:
            if hashes() != baseline:
                raise RuntimeError("test executable changed")
            with tempfile.TemporaryDirectory(prefix="knix-endurance-") as tmp:
                batch(Path(tmp), binary, fixture, row["width"], row, exclusive=exclusive)
            row["finish"] = time.monotonic() - start
            if row["finish"] >= (minute + 1) * 60:
                raise TimeoutError("missed one-minute batch deadline")
            row["status"] = "PASS"
        except Exception as exc:
            row["error"] = repr(exc)
            raise
        finally:
            print(json.dumps(row), file=report, flush=True)
    print(json.dumps(dict(status="PASS", minutes=minutes, sha256=baseline)), file=report)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--knix", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--preflight", action="store_true", help="one batch only")
    parser.add_argument("--exclusive", action="store_true", help="exercise Linux --rw-exclusive mounts")
    args = parser.parse_args()
    with args.report.open("x") as stream:
        run(args.knix.resolve(strict=True), args.fixture.resolve(strict=True), stream,
            0 if args.preflight else 7 * 24 * 60, args.exclusive)
