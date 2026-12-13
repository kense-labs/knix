"""Repeat a 64-way overlap comparison in alternating package order."""
import argparse
import json
from pathlib import Path
import tempfile

from audit_launch import repeat_ratios
from launch import batch, stage


def repeat(args, root, stream):
    runners = {name: stage(path, root / name)[0] for name, path in
               (("baseline", args.previous), ("candidate", args.current))}
    rows = []
    for i in range(20):
        row = dict(pair=i, width=64)
        for name in (list(runners) if i % 2 == 0 else reversed(runners)):
            with tempfile.TemporaryDirectory() as work:
                row[name] = batch(Path(work), runners[name], args.fixture.resolve(), 64)
        print(json.dumps(row), file=stream, flush=True)
        rows.append(row)
    print(json.dumps(repeat_ratios(rows)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("previous", "current", "fixture", "output"):
        parser.add_argument(arg, type=Path)
    args = parser.parse_args()
    with args.output.open("x") as report, tempfile.TemporaryDirectory() as tmp:
        repeat(args, Path(tmp), report)
