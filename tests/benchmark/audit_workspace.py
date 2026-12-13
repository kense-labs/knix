"""Validate all rotating Linux writable jobs against archived package identities."""
import argparse
import json
from pathlib import Path
from statistics import median

from audit_launch import positive
from launch import summarize
from stability import batch_metrics, require

DOCS = Path(__file__).resolve().parents[2] / "docs"
DATA = DOCS / "evidence/ga-dev"
MODES = ("baseline", "standard", "exclusive")


def expected_header(writev=False):
    target = "linux-x64"
    if writev:
        base = json.loads((DATA / "provenance/linux-x64.json").read_bytes())
        previous = dict(zip=base["zip_sha256"], binaries={
            key: base["files"][key]["sha256"] for key in ("knix", "knix-bootstrap")})
        current = json.loads((DATA / "writev/linux-x64.json").read_bytes())
        anchor = json.loads((DATA / "writev/stability/first.json").read_bytes())
    else:
        previous = json.loads((DOCS / "rc-1bcf175.json").read_bytes())["targets"][target]
        current = json.loads((DATA / "provenance/linux-x64.json").read_bytes())
        anchor = json.loads((DATA / "workspace/pair-initial.json").read_bytes())
    entries = current["files"]
    binaries = {name: entries[name]["sha256"] for name in ("knix", "knix-bootstrap")}
    require(anchor["zip_sha256"] == current["zip_sha256"] and all(
        anchor[mode]["inputs"][key] == digest for mode in ("standard", "exclusive")
        for key, digest in binaries.items()), "different long-test build")
    return dict(schema=1, system="Linux", arch="x86_64",
                inputs=dict(baseline=dict(target=target, zip=previous["zip"], binaries=previous["binaries"]),
                            standard=dict(target=target, zip=current["zip_sha256"], binaries=binaries)),
                sample=entries["example.elf"]["sha256"], fixture=anchor["standard"]["inputs"]["concurrent.elf"])


def package_header(previous, current, fixture):
    target = current["target"]
    require(target in ("linux-x64", "linux-arm64") and previous["target"] == target
            and previous["zip_sha256"] != current["zip_sha256"], "package targets or baseline")
    inputs = {}
    for key, record in (("baseline", previous), ("standard", current)):
        inputs[key] = dict(target=target, zip=record["zip_sha256"], binaries={
            k: record["files"][k]["sha256"] for k in ("knix", "knix-bootstrap")})
    return dict(schema=1, system="Linux", arch="aarch64" if target == "linux-arm64" else "x86_64",
                inputs=inputs, sample=current["files"]["example.elf"]["sha256"], fixture=fixture)


def audit(events, *, writev=False, header=None):
    if header is None:
        header = expected_header(writev)
    require(len(events) == 2 + 3 * (106 * 3 + 3 * 4 * 3), "incomplete journal")
    require(events[0] == header and events[-1] == dict(status="COMPLETE", fixture=header["fixture"]),
            "changed benchmark inputs")
    stream = iter(events[1:-1])
    groups = []
    for group in range(3):
        rows = {mode: dict(launch_ns=[], live=[]) for mode in MODES}
        for pair in range(106):
            for slot in range(3):
                mode = MODES[(group + pair + slot) % 3]
                row = next(stream)
                elapsed = row["elapsed_ns"]
                require(type(elapsed) is int and elapsed > 0 and row["output_ok"] is True
                        and row["warmup"] is (pair < 5) and type(row["exit"]) is int
                        and row == dict(group=group, pair=pair, mode=mode, warmup=pair < 5,
                                        elapsed_ns=elapsed, exit=0, output_ok=True), "invalid short job")
                if pair >= 5:
                    rows[mode]["launch_ns"].append(elapsed)
        for repeat in range(3):
            for index, width in enumerate((1, 8, 32, 64)):
                for slot in range(3):
                    mode = MODES[(group + repeat + index + slot) % 3]
                    row = next(stream)
                    require((row["group"], row["repeat"], row["width"], row["mode"]) ==
                            (group, repeat, width, mode) and "error" not in row and row["stage"] == "complete"
                            and row.get("workspace") == ("exclusive" if mode == "exclusive" else None),
                            "invalid live batch")
                    batch_metrics(row)
                    rows[mode]["live"].append(row)
        groups.append(summarize(rows))
    summary = {}
    for mode in MODES:
        series = [group[mode] for group in groups]
        stats = {f"p{p}_ms": median(g[f"p{p}_ns"] for g in series)/1e6 for p in (50, 95, 99)}
        for width in ("1", "8", "32", "64"):
            stats[width] = {key: median(g[width][key] for g in series) for key in ("jobs_sec", "rss_sum")}
        summary[mode] = stats
    return dict(groups=groups, summary=summary)


def repeat64(events, *, writev=False, header=None):
    if header is None:
        header = expected_header(writev)
    require(len(events) == 62 and events[0] == header
            and events[-1] == dict(status="COMPLETE", fixture=header["fixture"]), "incomplete 64-way study")
    samples = {mode: [] for mode in MODES}
    for i, row in enumerate(events[1:-1]):
        group, slot = divmod(i, 3)
        mode = MODES[(group + slot) % 3]
        require((row["group"], row["repeat"], row["mode"], row["width"]) == (group, 0, mode, 64)
                and "error" not in row and row["stage"] == "complete"
                and row.get("workspace") == ("exclusive" if mode == "exclusive" else None),
                "invalid repeat batch")
        batch_metrics(row)
        samples[mode].append(row["elapsed"])
    summary = {}
    for mode, reference in (("standard", "baseline"), ("exclusive", "baseline"), ("exclusive", "standard")):
        ratios = [a/b for a, b in zip(samples[reference], samples[mode])]
        summary[mode + "_vs_" + reference] = dict(median_ratio=median(ratios),
                                                 slower=sum(r < 1 for r in ratios), pairs=len(ratios))
    return summary


def limits(summary, p99, throughput):
    for mode in ("standard", "exclusive"):
        if p99 is not None:
            require(summary[mode]["p99_ms"] <= p99, mode + " exceeds P99 limit")
        if throughput is not None:
            require(summary[mode]["64"]["jobs_sec"] >= throughput, mode + " below throughput limit")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("journal", type=Path)
    parser.add_argument("--repeat64", type=Path)
    parser.add_argument("--max-p99-ms", type=positive)
    parser.add_argument("--min-jobs-sec-64", type=positive)
    parser.add_argument("--writev", action="store_true", help="compare the pre-fix and snapshot packages")
    parser.add_argument("--packages", nargs=3, type=Path, metavar=("OLD_INVENTORY", "NEW_INVENTORY", "FIXTURE"))
    args = parser.parse_args()
    header = None
    if args.packages:
        import hashlib
        if args.writev:
            parser.error("choose one baseline")
        old, new, fixture = args.packages
        header = package_header(json.loads(old.read_bytes()), json.loads(new.read_bytes()),
                                hashlib.sha256(fixture.read_bytes()).hexdigest())
    report = audit([json.loads(line) for line in args.journal.read_bytes().splitlines()], writev=args.writev, header=header)
    if args.repeat64:
        report["repeat64"] = repeat64([json.loads(line) for line in args.repeat64.read_bytes().splitlines()], writev=args.writev, header=header)
    print(json.dumps(report, indent=2))
    limits(report["summary"], args.max_p99_ms, args.min_jobs_sec_64)
