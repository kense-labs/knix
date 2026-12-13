"""Audit the Windows short-job comparison independently of the release matrix."""
import argparse
import hashlib
import json
import math
from pathlib import Path
from statistics import median

from audit_phases import audit_batches, check, read


def audit(rows, header):
    identity, *batches = rows
    check(identity == header and header["width"] == 16 and header["system"].startswith("Windows-"),
          "mixed overlap inputs")
    schedule = ["alone", "python", "version", "python", "version", "alone", "version", "alone", "python"]
    check([b["label"] for b in batches] == schedule, "incomplete or reordered comparison")
    result = audit_batches(batches, [1] * len(schedule), True)
    groups = {label: [] for label in schedule[:3]}
    for batch, measured in zip(batches, result["batches"]):
        controls = batch["controls"]
        check(len(controls) == (0 if batch["label"] == "alone" else header["width"]), "missing short jobs")
        release = batch["release_seconds"]
        ready = batch["ready_seconds"]
        check(0 < ready < math.inf and 0 <= batch["cpu_ms"] < math.inf
              and 0 < batch["kernel_lifetime_ms"] < math.inf, "invalid controller lifetime")
        for c in controls:
            check(c["exit"] == 0 and -ready-release <= c["start"] <= c["printed"] <= -release
                  and c["printed"] <= c["exited"] < math.inf, "invalid short job")
            check(0 <= c["cpu_ms"] < math.inf and 0 < c["kernel_lifetime_ms"] < math.inf,
                  "invalid short job lifetime")
        groups[batch["label"]].append(dict(
            guest_relay=measured["relay"], guest_exit=measured["exited"],
            after_relay=measured["median_after_relay"], guest_cpu_ms=batch["cpu_ms"],
            observed_at_release=sum(c["exited"] > 0 for c in controls),
            observed_at_relay=sum(c["exited"] > measured["relay"] for c in controls),
            over_15_after_print=sum(c["exited"] - c["printed"] > 15 for c in controls),
            over_15_kernel_lifetime=sum(c["kernel_lifetime_ms"] > 15000 for c in controls),
            max_control_cpu_ms=max((c["cpu_ms"] for c in controls), default=None),
            last_control_exit=max((c["exited"] for c in controls), default=None),
            control_tail=max((c["exited"] - c["printed"] for c in controls), default=None)))
    return dict(guest_status=result["status"], groups=groups,
                median_after_relay={k: median(r["after_relay"] for r in v) for k, v in groups.items()})


def compare(folder, controller, fixture):
    paths = {key: folder / ("overlap-" + key + ".jsonl") for key in ("direct", "nested")}
    rows = {key: read(path) for key, path in paths.items()}
    header = rows["direct"][0]
    check(header["controller"] == controller and header["fixture"] == fixture, "wrong package or fixture")
    check(len(header["python"]) == 64 and all(c in "0123456789abcdef" for c in header["python"]),
          "missing Python digest")
    runs = {k: audit(v, header) for k, v in rows.items()}
    return dict(schema=1, scope="DIAGNOSTIC_ONLY", inputs=header, runs=runs,
                logs={k: hashlib.sha256(v.read_bytes()).hexdigest() for k, v in paths.items()})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--fixture-sha256", required=True)
    args = parser.parse_args()
    inv = json.loads(args.inventory.read_bytes())
    check(inv["target"] == "windows-x64", "wrong platform")
    result = compare(args.folder, inv["files"]["knix.exe"]["sha256"], args.fixture_sha256)
    print(json.dumps(result, indent=2, sort_keys=True))
    raise SystemExit(int(any(r["guest_status"] != "PASS" for r in result["runs"].values())))
