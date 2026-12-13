"""Compare guest results with host controls and retain a separate host verdict."""
import argparse
from collections import Counter
import json
import math
from pathlib import Path
from statistics import median

from audit_events import audit
from audit_launch import compare
from qualification import lifecycle


def rows(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def timing(path):
    header, *samples = rows(path)
    programs = {"c", "k", "knix", "msvc", "python", "cmd"}
    expected = {(p, mode): 3 for p in programs for mode in ("inherit", "no_window")}
    if set(header["sha256"]) != programs or Counter((r["program"], r["mode"]) for r in samples) != expected:
        raise ValueError("missing timing controls")
    for r in samples:
        values = [r[k] for k in ("spawn_ms", "first_ms", "signaled_ms", "stdout_eof_ms",
                                 "stderr_eof_ms", "cpu_ms", "kernel_lifetime_ms")]
        if (not all(math.isfinite(v) and v >= 0 for v in values)
                or not r["spawn_ms"] <= r["first_ms"] <= r["stdout_eof_ms"]
                or r["spawn_ms"] > min(r["stderr_eof_ms"], r["signaled_ms"])):
            raise ValueError("invalid timing")
    return header["sha256"], {p: median(r["signaled_ms"]-r["first_ms"] for r in samples
                                      if r["program"] == p) for p in sorted(programs)}


def match(events, report, controllers):
    for name, group in report["results"].items():
        data = [r for r in events[1:] if r["name"] == name]
        if (controllers[name] != group["controller"]
                or group["launch_ns"] != [r["elapsed_ns"] for r in data if r.get("warmup") is False]
                or group["live"] != [{k: v for k, v in r.items() if k not in ("name", "repeat")}
                                     for r in data if "width" in r]):
            raise ValueError("journal disagrees with report")


def review(root):
    vm = root / "windows-hyperv"
    meta = json.loads((vm / "host.json").read_bytes())
    report = json.loads((vm / "launch.json").read_bytes())
    host = audit(rows(root / "windows-launch.events.jsonl"))
    events = rows(vm / "launch.events.jsonl")
    guest = audit(events)
    if guest["status"] != "PASS" or guest["controllers"] != host["controllers"]:
        raise ValueError("missing guest matrix or changing controllers")
    stats = compare([report])
    build = json.loads((root / "rebuild.json").read_bytes())["targets"]["windows-x64"]["matches"]
    if (meta["nested"] is not False or report["system"] != "Windows"
            or meta["controller"].lower() != build["knix.exe"]
            or report["sample"] != build["example.elf"] or report["fixture"] != meta["fixture"].lower()):
        raise ValueError("guest identity mismatch")
    match(events, report, guest["controllers"])
    revisit = json.loads((root / "windows-host-revisit.json").read_bytes())
    journal = rows(root / "windows-host-revisit.events.jsonl")
    second = audit(journal)
    if (second["controllers"] != host["controllers"] or second["status"] != "PASS"
            or any(report[key] != revisit[key] for key in ("system", "arch", "fixture", "sample"))):
        raise ValueError("host revisit mismatch")
    compare([revisit])
    match(journal, revisit, second["controllers"])
    host_ids, host_ms = timing(root / "windows-kernel-times.jsonl")
    vm_ids, vm_ms = timing(vm / "timing.jsonl")
    if (vm_ids["knix"] != build["knix.exe"] or guest["controllers"]["candidate"] != vm_ids["knix"]
            or any(vm_ids[k] != host_ids[k] for k in ("c", "k", "msvc", "knix"))):
        raise ValueError("different control binaries")
    lifecycle(rows(vm / "lifecycle.jsonl"), windows=True, rounds=3)
    controller = json.loads((vm / "controller.json").read_bytes())
    if not controller["descendants"] or controller["exclusive_reopen"] is not True or not 0 < controller["seconds"] <= 3:
        raise ValueError("missing controller cleanup")
    return dict(host=host["status"], host_revisit=second["status"], guest=guest["status"], guest_stats=stats,
                guest_max_exit=max(r["exit_seconds"] for r in events if "width" in r),
                host_after_line_ms=host_ms, guest_after_line_ms=vm_ms)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    result = review(parser.parse_args().directory)
    print(json.dumps(result))
    if result["host"] != "PASS":
        raise SystemExit(1)
