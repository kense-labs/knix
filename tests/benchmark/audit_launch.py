"""Recompute same-host package comparisons from raw samples and optional owner SLOs."""
import argparse
import json
import math
from pathlib import Path
from statistics import median

from launch import summarize


def compare(groups):
    if not groups:
        raise ValueError("no reports")
    seen = set()
    identity = None
    for data in groups:
        rows = data["results"]
        if set(rows) != {"baseline", "candidate"} or data["warmup"] != 5:
            raise ValueError("comparison schema")
        current = (data["system"], data["arch"], data["sample"], data["fixture"],
                   rows["baseline"]["controller"], rows["candidate"]["controller"])
        if current[-1] == current[-2] or (identity and current != identity):
            raise ValueError("changing inputs or identical controllers")
        identity = current
        for row in rows.values():
            samples = tuple(row["launch_ns"])
            if samples in seen:
                raise ValueError("repeated samples")
            seen.add(samples)
            if [r["width"] for r in row["live"]] != [1, 8, 32, 64] * 3:
                raise ValueError("missing or out-of-order batches")
            if not all(math.isfinite(r[k]) for r in row["live"]
                       for k in ("elapsed", "ready_seconds", "workers", "rss_sum")):
                raise ValueError("invalid live data")
        if summarize(rows) != data["summary"]:
            raise ValueError("inconsistent statistics")
    stats = {}
    for name in ("baseline", "candidate"):
        measures = [d["summary"][name] for d in groups]
        result = {f"p{p}_ms": median(m[f"p{p}_ns"] for m in measures) / 1e6 for p in (50, 95, 99)}
        result.update(jobs_sec_64=median(m["64"]["jobs_sec"] for m in measures),
                      rss_bytes_64=median(m["64"]["rss_sum"] for m in measures))
        stats[name] = result
    return stats


def repeat_ratios(rows):
    if [r["pair"] for r in rows] != list(range(20)):
        raise ValueError("expected 20 ordered pairs")
    for r in rows:
        for name in ("baseline", "candidate"):
            batch = r[name]
            if not (r["width"] == 64 and batch["workers"] >= 64 and batch["rss_sum"] > 0
                    and 0 < batch["ready_seconds"] <= batch["elapsed"] < math.inf):
                raise ValueError("invalid pair")
    ratios = [r["baseline"]["elapsed"] / r["candidate"]["elapsed"] for r in rows]
    return dict(median_ratio=median(ratios), slower=sum(x < 1 for x in ratios), pairs=len(rows))


def positive(value):
    number = float(value)
    if not 0 < number < math.inf:
        raise argparse.ArgumentTypeError("expected a finite positive threshold")
    return number


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reports", nargs="+", type=Path)
    parser.add_argument("--max-p99-ms", type=positive)
    parser.add_argument("--min-jobs-sec-64", type=positive)
    args = parser.parse_args()
    stats = compare([json.loads(p.read_bytes()) for p in args.reports])
    print(json.dumps(stats))
    if args.max_p99_ms and stats["candidate"]["p99_ms"] > args.max_p99_ms:
        raise SystemExit("P99 exceeds specified SLO")
    if args.min_jobs_sec_64 and stats["candidate"]["jobs_sec_64"] < args.min_jobs_sec_64:
        raise SystemExit("throughput below specified SLO")
