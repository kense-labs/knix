"""Join local test-thread wait intervals to deferred exit markers. Export durations only."""
import argparse
import hashlib
import json
from pathlib import Path

from audit_phases import check, deferred_trace, read

IDENTITY = ("pid", "tid", "process_start")
CLOCKS = ("process_start", "thread_start", "marker", "detach", "thread_end", "process_end")


def identity(item):
    return tuple(item[k] for k in IDENTITY)


def interval(sample):
    t = sample["local_timeline"]
    check(set(t) == {*IDENTITY, *CLOCKS, "qpc_start", "qpc_end"}
          and all(type(v) is int and v > 0 for v in t.values()), "invalid timeline")
    times = [t[k] for k in CLOCKS]
    check(times == sorted(times) and t["qpc_end"] - t["qpc_start"] == sample["interval_ticks"],
          "inconsistent timeline order")
    for key, start, end in (("process_us", 0, 5), ("thread_us", 1, 4),
                            ("creation_gap_us", 0, 1), ("marker_from_creation_us", 0, 2),
                            ("marker_to_detach_us", 2, 3), ("exit_gap_us", 4, 5)):
        check((times[end] - times[start]) / 10 == sample[key], "timeline duration mismatch")
    return t


def align(rows, controller, fixture, waits=None):
    report = deferred_trace(rows, controller, fixture)
    threads = {}
    for batch, row in enumerate(rows[1:]):
        for index, sample in enumerate(row["samples"]):
            t = interval(sample)
            key = identity(t)
            check(key not in threads, "duplicate sample")
            threads[key] = (t, batch, index, sample["exited"] > 15, [])
    if waits is not None:
        check(waits, "empty wait export")
        for item in waits:
            check(set(item) == {*IDENTITY, "start", "end"} and all(type(v) is int and v > 0
                  for v in item.values()), "invalid wait export")
            key = identity(item)
            check(key in threads, "unmatched test thread")
            t, _, _, _, events = threads[key]
            start, end = item["start"], item["end"]
            check(t["thread_start"] <= start < end <= t["thread_end"], "wait outside thread lifetime")
            events.append((start, end))
    observations = []
    for t, batch, index, late, events in threads.values():
        previous = total = 0
        for start, end in sorted(events):
            check(start >= previous, "overlapping wait intervals")
            total += max(0, min(end, t["detach"]) - max(start, t["marker"]))
            previous = end
        observations.append(dict(batch=batch, index=index, late=late, interval_us=(t["detach"]-t["marker"])/10,
                                 events=len(events), observed_wait_us=total/10 if events else None))
    return dict(scope="DIAGNOSTIC_ONLY", controller=controller, fixture=fixture, status=report["status"],
                late=sum(row["late"] for row in observations), observations=observations)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("timeline", "binary", "fixture", "out"):
        parser.add_argument(key, type=Path)
    parser.add_argument("--waits", type=Path, help="local test-thread intervals in FILETIME ticks, JSONL")
    args = parser.parse_args()
    result = align(read(args.timeline), hashlib.sha256(args.binary.read_bytes()).hexdigest(),
                   hashlib.sha256(args.fixture.read_bytes()).hexdigest(), read(args.waits) if args.waits else None)
    with args.out.open("x") as stream:
        print(json.dumps(result, sort_keys=True, indent=2), file=stream)
    print(result["status"], result["late"], len(result["observations"]))
    raise SystemExit(int(result["status"] != "PASS"))
