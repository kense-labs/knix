"""Validate a launch journal, preserving any terminal failure separately from latency."""
import argparse
import json
from pathlib import Path
import re

from launch import percentiles


def audit(events):
    if not events or set(events[0]) != {"controllers"}:
        raise ValueError("missing identities")
    ids = events[0]["controllers"]
    names = ["baseline", "candidate"]
    if (set(ids) != set(names) or len(set(ids.values())) != 2
            or not all(re.fullmatch("[a-f0-9]{64}", v) for v in ids.values())):
        raise ValueError("invalid controller hashes")
    samples = {name: [] for name in names}
    result = dict(controllers=ids, status="INCOMPLETE", launches=0, completed_batches=0)
    iterator = iter(events[1:])
    for pair in range(106):
        for name in (names if pair % 2 == 0 else reversed(names)):
            row = next(iterator, None)
            if row is None:
                return result
            if (row["pair"] != pair or row["name"] != name or row["warmup"] is not (pair < 5)
                    or type(row["elapsed_ns"]) is not int or row["elapsed_ns"] <= 0):
                raise ValueError("invalid launch")
            result["launches"] += 1
            if pair >= 5:
                samples[name].append(row["elapsed_ns"])
    result["short_jobs"] = {name: percentiles(values) for name, values in samples.items()}
    for repeat in range(3):
        for j, width in enumerate((1, 8, 32, 64)):
            for name in (names if (repeat + j) % 2 == 0 else reversed(names)):
                row = next(iterator, None)
                if row is None:
                    return result
                if (row["repeat"], row["width"], row["name"]) != (repeat, width, name):
                    raise ValueError("invalid batch order")
                if "error" in row:
                    if list(iterator):
                        raise ValueError("unexpected continuation after failure")
                    return dict(result, status="FAIL", failure=row)
                if (row["stage"] != "complete" or row["workers"] < width or row["rss_sum"] <= 0
                        or not 0 < row["writeback_seconds"] <= row["exit_seconds"] <= 15
                        or not 0 < row["ready_seconds"] <= row["elapsed"] < float("inf")):
                    raise ValueError("invalid batch")
                result["completed_batches"] += 1
    if list(iterator):
        raise ValueError("trailing data")
    return dict(result, status="PASS")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("journal", type=Path)
    args = parser.parse_args()
    result = audit([json.loads(line) for line in args.journal.read_text().splitlines()])
    print(json.dumps(result))
    if result["status"] != "PASS":
        raise SystemExit(1)
