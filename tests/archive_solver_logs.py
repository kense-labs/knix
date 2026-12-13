"""Collect the raw logs for one release proof report without following report paths."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path


def collect(report, build):
    expected = json.loads(report.read_bytes())["log_sha256"]
    logs = {}
    for directory in (build / "formal", build / "entry-proof", build / "delivery-proof",
                      report.parent / "workspace-proof"):
        before = len(logs)
        for path in directory.rglob("*.log"):
            name = directory.name + "/" + path.relative_to(directory).as_posix()
            raw = path.read_bytes()
            if hashlib.sha256(raw).hexdigest() != expected.get(name):
                raise ValueError(f"unexpected or modified log {name}")
            logs[name] = raw.decode("utf-8")
        if len(logs) == before:
            raise ValueError(f"missing logs for {directory.name}")
    if logs.keys() != expected.keys():
        raise ValueError("incomplete log set")
    return logs


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    logs = collect(args.report, Path("build"))
    data = json.dumps(logs, sort_keys=True, separators=(",", ":")).encode()
    output = args.report.with_name("solver-logs.json.gz")
    with output.open("xb") as stream:
        stream.write(gzip.compress(data, mtime=0))
    print("archived", len(logs), "verified logs")
