"""Measure time to first output and process exit without starting a guest."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import time


def measure(label, cmd, expected, output):
    start = time.perf_counter_ns()
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
        spawned = time.perf_counter_ns()
        # The controlled probes each write exactly one short line.
        line = child.stdout.readline()
        written = time.perf_counter_ns()
        rest, error = child.communicate(timeout=15)
    end = time.perf_counter_ns()
    if rest or error or child.returncode != expected or not line:
        raise ValueError((label, child.returncode))
    if label == "knix":
        if json.loads(line)["name"] != "knix":
            raise ValueError("missing version")
    elif line.strip() != b"minimal":
        raise ValueError("unexpected control output")
    row = dict(program=label, sha256=hashlib.sha256(cmd[0].read_bytes()).hexdigest(),
               spawn_ns=spawned-start, first_line_ns=written-start, after_line_ns=end-written)
    print(json.dumps(row), file=output, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("control", "minimal", "knix", "report"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    programs = [("c", [args.control], 42), ("k", [args.minimal], 42),
                ("knix", [args.knix, "version", "--json"], 0)]
    with args.report.open("x") as output:
        for i in range(3):
            for item in programs[i:] + programs[:i]:
                measure(*item, output)
