"""Recompute the complete three-round Windows controller exit comparison."""
import argparse
import hashlib
import json
from pathlib import Path

from audit_phases import check, phases, read


def summarize(rows, controller, fixture):
    header = rows[0]
    check(header.get("study_all") is True, "need full diagnostic protocol")
    audited = phases(rows, controller, fixture)
    groups = {}
    for width in (1, 8, 32, 64):
        batches = [b for b in rows[1:] if b["width"] == width]
        jobs = [s for b in batches for s in b["samples"]]
        check(len(batches) == 3 and len(jobs) == width * 3, "missing round")
        times = sorted(s["exited"] for s in jobs)
        groups[str(width)] = dict(jobs=len(jobs), failed_batches=sum(b["status"] == "FAIL" for b in batches),
            late_exits=sum(x > 15 for x in times), late_relays=sum(s["relay"] > 15 for s in jobs),
            slowest_writeback=max(b["writeback_seconds"] for b in batches),
            slowest_relay=max(s["relay"] for s in jobs), slowest_exit=times[-1],
            p99_exit=times[(99 * len(times) + 99) // 100 - 1])
    return dict(status=audited["status"], widths=groups)


def compare(directory, fixture):
    inventory = json.loads((directory / "dependencies.json").read_bytes())
    check(inventory["target"] == "windows-x64", "wrong target")
    controller = inventory["files"]["knix.exe"]["sha256"]
    runs = {}
    reference = None
    for label in ("direct", "nested"):
        path = directory / ("all-" + label + ".jsonl")
        rows = read(path)
        if reference is None:
            reference = rows[0]
        check(reference == rows[0], "different systems or protocol")
        runs[label] = summarize(rows, controller, fixture)
        runs[label]["log_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    return dict(schema=1, controller=controller, fixture=fixture, system=reference["system"],
                runs=runs, status="PASS" if all(r["status"] == "PASS" for r in runs.values()) else "FAIL")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--fixture-sha256", required=True)
    args = parser.parse_args()
    result = compare(args.directory, args.fixture_sha256)
    print(json.dumps(result, sort_keys=True, indent=2))
    raise SystemExit(0 if result["status"] == "PASS" else 1)
