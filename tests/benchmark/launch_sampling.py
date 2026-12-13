"""Alternate reference and local Linux sampling on the same live fixture."""
import argparse
import json
from pathlib import Path
from statistics import median
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from concurrency import batch
from qualification import require
from stability import batch_metrics, digest

WIDTHS = (1, 8, 32, 64)
MODES = ("standard", "exclusive")
METHODS = ("psutil", "local")


def schedule():
    for i in range(7):
        for mode in MODES[::1 if i % 2 else -1]:
            for width in WIDTHS:
                for method in (("compare",) if not i else METHODS[::1 if i % 2 else -1]):
                    yield i, mode, width, method


def audit(rows, inventory, fixture):
    header, *items = rows
    require(header == dict(schema=1, zip_sha256=inventory["zip_sha256"], inputs={
        "concurrent.elf": fixture, **{k: inventory["files"][k]["sha256"] for k in ("knix", "knix-bootstrap")}}),
        "wrong sampling inputs")
    expected = list(schedule())
    require(len(items) == len(expected), "incomplete sampling run")
    for row, (i, mode, width, method) in zip(items, expected):
        require((row["round"], row.get("workspace", "standard"), row["width"], row["sampler"]) ==
                (i, mode, width, method) and row["status"] == "PASS" and not row.get("sampler_fallbacks"),
                "failed or reordered sample")
        batch_metrics(row)
    result = {}
    for mode in MODES:
        for width in WIDTHS:
            for method in METHODS:
                group = [r for r in items if r.get("workspace", "standard") == mode
                         and r["width"] == width and r["sampler"] == method]
                result[f"{mode}/{width}/{method}"] = {key: median(r[key] for r in group) for key in (
                    "launch_seconds", "spawn_seconds", "waiting_seconds", "sampling_seconds",
                    "ready_seconds", "exit_seconds", "elapsed", "rss_sum", "workers")}
    return result


def run(build, inventory, report, fixture):
    require(sys.platform == "linux", "Linux only")
    files = ("knix", "knix-bootstrap", "concurrent.elf")
    def inputs():
        return {k: digest((build / k).read_bytes()) for k in files}
    header = dict(schema=1, inputs=inputs(), zip_sha256=inventory["zip_sha256"])
    require(header["inputs"]["concurrent.elf"] == fixture and all(
        header["inputs"][k] == inventory["files"][k]["sha256"] for k in files[:2]), "unexpected binary")
    with report.open("x") as stream:
        print(json.dumps(header), file=stream, flush=True)
        for i, mode, width, method in schedule():
            row = dict(round=i, width=width, status="FAIL")
            try:
                with tempfile.TemporaryDirectory() as root:
                    batch(Path(root), build / "knix", build / "concurrent.elf", width, row,
                          exclusive=mode == "exclusive", method=method)
                require(not row.get("sampler_fallbacks"), "local sampler unavailable")
                require(inputs() == header["inputs"], "changed binary")
                row["status"] = "PASS"
            finally:
                print(json.dumps(row), file=stream, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("fixture_sha256")
    parser.add_argument("report", type=Path)
    parser.add_argument("--build", type=Path)
    args = parser.parse_args()
    inv = json.loads(args.inventory.read_bytes())
    if args.build:
        run(args.build.resolve(), inv, args.report, args.fixture_sha256)
    print(json.dumps(audit(list(map(json.loads, args.report.read_bytes().splitlines())), inv,
                           args.fixture_sha256), indent=2))
