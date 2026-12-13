"""Audit completed O34 runs. In-progress logs never pass this gate."""
import argparse
import hashlib
import json
import math
from pathlib import Path

from qualification import lifecycle, require
from resident_rss import excessive, median_twice, window_seconds


SAMPLING = ("launch_seconds", "spawn_seconds", "waiting_seconds", "sampling_seconds")


def batch_metrics(row):
    require(type(row["workers"]) is int and row["workers"] >= row["width"], "workers")
    require(type(row["rss_sum"]) is int and row["rss_sum"] > 0, "RSS")
    require(0 < row["ready_seconds"] <= row["elapsed"] < math.inf, "batch timing")
    if set((*SAMPLING, "sampler", "sampler_fallbacks")).intersection(row):
        require(row.get("sampler") in ("psutil", "local", "compare") and
                all(type(row.get(k)) in (float, int) and 0 <= row[k] < math.inf for k in SAMPLING),
                "invalid sampler timings")
        fallback = row.get("sampler_fallbacks", 0)
        require(type(fallback) is int and 0 <= fallback <= row["width"] and
                (not fallback or row["sampler"] == "local"), "invalid sampler fallback")
        require(row["spawn_seconds"] <= row["launch_seconds"] and
                row["launch_seconds"] + row["waiting_seconds"] + row["sampling_seconds"]
                <= row["ready_seconds"] + 1e-8, "overlapping startup timings")
    phases = {"stage", "writeback_seconds", "exit_seconds"}
    if phases.intersection(row):
        require(phases <= row.keys() and row["stage"] == "complete", "partial phase metrics")
        require(0 < row["writeback_seconds"] <= row["exit_seconds"] <= 15, "deadline")
        require(row["ready_seconds"] + row["exit_seconds"] <= row["elapsed"] + .001,
                "impossible batch timing")
    else:
        # Older records lack release timestamps. Release follows the barrier.
        require(row["elapsed"] - row["ready_seconds"] <= 15, "unverified exit deadline")


def matrix(rows):
    require([r["width"] for r in rows] == [1, 8, 32, 64], "incomplete concurrency matrix")
    for row in rows:
        require(row["status"] == "PASS", "failed batch")
        batch_metrics(row)


def resident(rows, seconds=259200, *, partial=False, rss=None):
    complete = bool(rows and rows[-1] == dict(status="PASS", seconds=seconds))
    require(complete or (partial and rows and "status" not in rows[-1]), "missing completion")
    samples = rows[:-1] if complete else rows
    require(samples, "no samples")
    last = 0
    for i, row in enumerate(samples, 1):
        require("status" not in row, "unexpected resident status")
        require(last < seconds and 0 < row["seconds"] - last <= 65, "timestamp discontinuity")
        last = row["seconds"]
        require(row["cycles"] == i * 100, "cycle discontinuity")
    require(not complete or last >= seconds, "short run")
    window = window_seconds(seconds)
    stable = [r for r in samples if r["seconds"] >= window]
    for role in ("controller", "worker"):
        require(len({r[role]["pid"] for r in samples}) == 1, "process changed")
        require(all(all(type(r[role][key]) is int and r[role][key] >= minimum
                        for key, minimum in (("pid", 1), ("rss", 1), ("handles", 0)))
                    for r in samples), "invalid measurement")
        if not stable:
            require(not complete, "missing stable samples")
            continue
        require(len({r[role]["handles"] for r in stable}) == 1, "handle count changed")
        first = [r[role]["rss"] for r in stable if r["seconds"] < 2 * window]
        if not complete and last < 3 * window:
            continue
        end = seconds if complete else last
        final = [r[role]["rss"] for r in stable if r["seconds"] >= end - window]
        require(first and final, "missing stable window")
        before, after = median_twice(first), median_twice(final)
        require(not excessive(before, after), "RSS growth")
        if rss is not None:
            rss[role] = dict(first_samples=len(first), last_samples=len(final),
                             first_median_bytes=before / 2, last_median_bytes=after / 2,
                             change_bytes=(after - before) / 2, idle_handles=stable[0][role]["handles"])
    require(samples[0]["controller"]["pid"] != samples[0]["worker"]["pid"], "invalid process pair")
    return samples[-1]["cycles"]


def endurance(rows, hashes, minutes=7 * 24 * 60, *, partial=False):
    complete = len(rows) == minutes + 2 and rows[-1] == dict(status="PASS", minutes=minutes, sha256=hashes)
    require(complete or (partial and 0 < len(rows) <= minutes + 1), "incomplete endurance or changed files")
    batches = rows[:-1] if complete else rows
    for i, row in enumerate(batches):
        require(row["status"] == "PASS" and row["minute"] == i, "failed or missing batch")
        require(row["width"] == 8, "concurrency")
        batch_metrics(row)
        require(60 * i <= row["start"] < row["finish"] < 60 * (i + 1), "missed deadline")
        require(0 < row["ready_seconds"] <= row["elapsed"] <= row["finish"] - row["start"] + .001,
                "batch timing")


LOGS = ("concurrency", "repeat", "resident", "preflight", "endurance")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def checkpoint(directory, build, windows, previous=None, history=()):
    names = ["knix.exe"] if windows else ["knix", "knix-bootstrap"]
    inputs = {name: digest((build / name).read_bytes())
              for name in [*names, "lifecycle.elf", "concurrent.elf"]}
    return replay_logs(lambda name: (directory / (name + ".jsonl")).read_bytes(),
                       inputs, windows, previous, history)


def replay_logs(load, inputs, windows, previous=None, history=()):
    """Recompute the same log prefixes from live files or a captured archive."""
    if previous is not None:
        require(previous["schema"] == 1 and previous["status"] == "PREFIX_ONLY"
                and set(previous["logs"]) == set(LOGS), "invalid earlier checkpoint")
        require(previous["inputs"] == inputs, "test executable changed")
    lengths = [{} for _ in history]
    for saved in history:
        require(saved["schema"] == 1 and saved["status"] == "PREFIX_ONLY"
                and set(saved["logs"]) == set(LOGS) and saved["inputs"] == inputs,
                "invalid historical checkpoint")
    data, logs = {}, {}
    for name in LOGS:
        raw = load(name)
        require(raw.endswith(b"\n"), f"empty or torn {name} record")
        data[name] = [json.loads(line) for line in raw.splitlines()]
        floor = count = 0
        cumulative = hashlib.sha256()
        for saved, length in zip(history, lengths):
            old = saved["logs"][name]
            n = old["bytes"]
            require(type(n) is int and 0 < n <= len(raw) and n >= floor and raw[n-1:n] == b"\n",
                    f"{name} history changed or reversed")
            cumulative.update(memoryview(raw)[floor:n])
            require(cumulative.hexdigest() == old["sha256"], f"{name} history changed or reversed")
            count += raw.count(b"\n", floor, n)
            length[name] = count
            floor = n
        if previous is not None:
            old = previous["logs"][name]
            n = old["bytes"]
            require(type(n) is int and 0 < n <= len(raw) and raw[n-1:n] == b"\n"
                    and digest(raw[:n]) == old["sha256"], f"{name} prefix changed")
        logs[name] = dict(bytes=len(raw), sha256=digest(raw))
    expected = {k: v for k, v in inputs.items() if k != "lifecycle.elf"}
    endurance(data["preflight"], expected, minutes=0)
    for saved, length in zip(history, lengths):
        prefix = {name: data[name][:length[name]] for name in LOGS}
        endurance(prefix["preflight"], expected, minutes=0)
        prior = summarize(prefix, dict(schema=1, inputs=inputs, logs=saved["logs"]), windows, True,
                          saved.get("workspace") == "exclusive")
        require(prior == saved, "historical summary mismatch")
    return data, dict(schema=1, inputs=inputs, logs=logs)


def audit(directory, build, windows=False, partial=False, previous=None, exclusive=False, history=(), rss=None):
    for saved in ([previous] if previous is not None else []) + list(history):
        require(saved.get("workspace") == ("exclusive" if exclusive else None), "checkpoint workspace mode")
    data, record = checkpoint(directory, build, windows, previous, history)
    return summarize(data, record, windows, partial, exclusive, rss=rss)


def check_workspace(data, record, windows, exclusive):
    if exclusive:
        require(not windows, "Linux-only workspace lock")
        record["workspace"] = "exclusive"
    for name, rows in data.items():
        for row in rows:
            summary = ((name in ("preflight", "endurance") and set(row) == {"status", "minutes", "sha256"})
                       or (name == "resident" and set(row) == {"status", "seconds"}))
            native = name == "repeat" and row.get("mode") == "native"
            expected = None if summary or native else record.get("workspace")
            require(row.get("workspace") == expected, "unexpected workspace mode")


def smoke_summary(data, record, exclusive):
    check_workspace(data, record, False, exclusive)
    expected = {k: v for k, v in record["inputs"].items() if k != "lifecycle.elf"}
    for name in ("preflight", "endurance"):
        endurance(data[name], expected, minutes=0)
    matrix(data["concurrency"])
    cases = lifecycle(data["repeat"], False, rounds=2)
    cycles = resident(data["resident"], seconds=30)
    return dict(record, status="SMOKE_ONLY", cases=cases, cycles=cycles)


def summarize(data, record, windows, partial, exclusive, *, rss=None):
    check_workspace(data, record, windows, exclusive)
    matrix(data["concurrency"])
    cases = lifecycle(data["repeat"], windows, rounds=10000, partial=partial)
    samples = data["resident"]
    cycles = resident(samples, partial=partial, rss=rss)
    periodic = data["endurance"]
    endurance(periodic, data["preflight"][-1]["sha256"], partial=partial)
    last = samples[-2] if "status" in samples[-1] else samples[-1]
    return dict(record, status="PREFIX_ONLY" if partial else "PASS",
                cases=cases, rounds=cases // (4 if windows else 5), cycles=cycles,
                resident_seconds=last["seconds"], widths=[1, 8, 32, 64],
                batches=sum("minute" in r for r in periodic))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--build", type=Path, default=Path("build"), help="tested binaries and fixtures")
    parser.add_argument("--windows", action="store_true")
    parser.add_argument("--progress", action="store_true", help="audit partial files only, never certify completion")
    parser.add_argument("--previous", type=Path, help="verify raw log prefixes and executable hashes")
    parser.add_argument("--save", type=Path, help="write a new checkpoint after all checks pass")
    parser.add_argument("--exclusive", action="store_true", help="exercise Linux --rw-exclusive mounts")
    args = parser.parse_args()
    previous = json.loads(args.previous.read_bytes()) if args.previous else None
    result = audit(args.directory, args.build, args.windows, args.progress, previous, args.exclusive)
    if args.save:
        with args.save.open("x", encoding="utf-8") as stream:
            print(json.dumps(result, indent=2), file=stream)
    print(json.dumps(result))
