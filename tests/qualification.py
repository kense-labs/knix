"""Audit O27 raw measurements. This does not grant production approval."""
import argparse
import json
import math
from pathlib import Path
from statistics import median

from apps import CASES


def require(condition, message):
    if not condition:
        raise ValueError(message)


def lifecycle(rows, windows, rounds=100, *, partial=False):
    cases = [("Knix", name) for name in ("maps", "exit", "timeout", "quota")]
    if not windows:
        cases.insert(0, ("native", "maps"))
    expected = [(i, mode, case) for i in range(1, rounds + 1) for mode, case in cases]
    if partial:
        require(0 < len(rows) <= len(expected), "unexpected prefix length")
        expected = expected[:len(rows)]
    require(len(rows) == len(expected), f"expected {len(expected)} rows, got {len(rows)}")
    for row, key in zip(rows, expected):
        require((row["attempt"], row["mode"], row["case"]) == key, f"missing or reordered {key}")
        require(row["status"] == "PASS" and row["cleanup"] == "passed", f"failed {key}")
        require(row["exit"] == (124 if key[2] == "timeout" else 42), f"exit {key}")
        require(math.isfinite(row["seconds"]) and row["seconds"] > 0, f"duration {key}")
        count = row["workers_checked"]
        if windows:
            pids = row["workers"]
            require(count > 0 and len(set(pids)) == len(pids) == count
                    and all(type(p) is int and p > 0 for p in pids), f"workers {key}")
        else:
            require(count == (0 if key[2] == "maps" else 2), f"workers {key}")
    return len(rows)


def benchmarks(groups, target, sha):
    windows = target == "windows-x64"
    names = {"startup", "compute", "compute-mem", "compute-mem-16x",
             "syscall-micro", "read-blocks", "read-blocks-16x"}
    if not windows:
        names.add("read-stream")
    require(len(groups) == 3 and len({g["system"] for g in groups}) == 1, "three same-system groups required")
    require(len({json.dumps(g["workloads"], sort_keys=True) for g in groups}) == 3, "repeated group")
    for group in groups:
        if windows:
            require(group["architecture"] == "AMD64" and group["sha"] == sha and group["warmup"] == 2,
                    "Windows provenance")
        else:
            arch = "x86_64" if target == "linux-x64" else "aarch64"
            require(group["system"].startswith("Linux ") and group["system"].endswith(" " + arch)
                    and group["environment"] == "bare-metal", "Linux environment")
            require(group["pairs"] == 31 and group["warmup_pairs"] == 5, "pair counts")
        require(set(group["workloads"]) == names, "workload coverage")
        for name, modes in group["workloads"].items():
            require(set(modes) == ({"knix"} if windows else {"native", "knix"}), name)
            for result in modes.values():
                samples = result["samples_ns"]
                require(len(samples) == 31 and all(type(n) is int and n > 0 for n in samples), name)
                require(median(samples) == result["median_ns"] and sorted(samples)[29] == result["p95_ns"],
                        f"statistics {name}")
    return {name: median(g["workloads"][name]["knix"]["median_ns"] for g in groups)
            for name in sorted(names)}


def applications(report):
    expected = {(name, case) for name, cases in CASES.items() for case in cases.split()}
    actual = {(name, case) for name, cases in report.items() for case in cases}
    require(actual == expected, "application coverage")
    for name, case in expected:
        require(report[name][case]["status"] == "PASS", f"{name}/{case}")
    return len(actual)


def windows_profile(host):
    require(host["hypervisor"] is False, "hypervisor running or unknown")
    require(bool(host["cpu"]) and len(host["firmware"]) == len(host["cpu"])
            and all(value is False for value in host["firmware"]),
            "firmware virtualization on or unknown, diagnostic results only")


def guest_profile(host, settings):
    require(host["hypervisor"] is True and host["model"] == "Virtual Machine", "guest platform")
    require(settings["generation"] == 2 and settings["expose_virtualization_extensions"] is False,
            "guest must have nested virtualization disabled")
    require(bool(settings["id"]) and settings["id"] == settings["end_id"], "guest identity")


def verify_host(root, record, target, hyper_v=False):
    package = record["targets"][target]
    smoke = (root / "smoke.log").read_text().splitlines()
    expected = [f"rc-{record['sha'][:12]} {target} checksums verified", "inspect exit 0"]
    windows = target == "windows-x64"
    if windows:
        expected.append("admit exit 0")
    require(smoke == expected + ["run exit 42", "run exit 0", "run exit 124"], "package smoke")
    if windows:
        start = json.loads((root / "host.json").read_text())
        require(start["sha"] == record["sha"] and start["zip"] == package["zip"], "Windows candidate")
        require(start["host"] == json.loads((root / "host-end.json").read_text()), "host changed")
        require("Windows AppContainer ELF admission and execution passed" in
                (root / "admission.log").read_text().splitlines(), "admission")
        crash = json.loads((root / "controller-exit.log").read_text())
        require(crash["exclusive_reopen"] is True and crash["descendants"], "controller cleanup")
        lines = (root / "bash.log").read_text().splitlines()
        for name in ["dynamic Bash", "Bash PTY job control", "Bash PTY Readline"]:
            require(f"O24 Windows {name} passed" in lines, name)
        require(lines[-10:] == [f"pipeline and reopen passed {i}/10" for i in range(1, 11)], "pipeline")
        if hyper_v:
            require(start["profile"] == "hyper-v", "wrong test profile")
            guest_profile(start["host"], json.loads((root / "vm.json").read_bytes()))
        else:
            require(start["profile"] == "physical", "guest record cannot qualify hardware")
            windows_profile(start["host"])
    else:
        lines = (root / "environment.txt").read_text().splitlines()
        arch = "x86_64" if target == "linux-x64" else "aarch64"
        require("4096" in lines and "none" in lines and any(
            line.startswith("Linux ") and line.endswith(" " + arch) for line in lines), "host profile")
        require("Linux ELF runner integration passed" in (root / "integration.log").read_text().splitlines(),
                "incomplete integration")
        require(f"O23 Linux regressions passed on {arch}" in (root / "o23.log").read_text().splitlines(),
                "O23 regressions")
        if arch == "x86_64":
            lines = (root / "bash.log").read_text().splitlines()
            direct = [f"pipeline and reopen passed {i}" for i in range(1, 11)]
            online = [f"O29 Bash pipeline and reopen passed ({i}/10)" for i in range(1, 11)]
            require(lines[-10:] in (direct, online), "pipeline")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("record", type=Path)
    parser.add_argument("target", choices=["linux-x64", "linux-arm64", "windows-x64"])
    parser.add_argument("directory", type=Path)
    parser.add_argument("--hyper-v", action="store_true", help="validate guest diagnostics only")
    args = parser.parse_args()
    if args.hyper_v and args.target != "windows-x64":
        parser.error("--hyper-v is for Windows x64")
    root = args.directory
    record = json.loads(args.record.read_text())
    binaries = record["targets"][args.target]["binaries"]
    actual = {}
    for line in (root / "binaries.sha256").read_text().splitlines():
        digest, path = line.split()
        name = Path(path).name
        require(name not in actual, "duplicate binary")
        actual[name] = digest
    require(actual == binaries, "binary digests")
    windows = args.target == "windows-x64"
    rows = [json.loads(line) for line in (root / "lifecycle.jsonl").read_text().splitlines()]
    print("Lifecycle cases verified", lifecycle(rows, windows))
    if not windows:
        print("Applications verified", applications(json.loads((root / "applications.json").read_text())))
    reports = [json.loads((root / f"benchmark-{i}.json").read_bytes()) for i in range(1, 4)]
    print("Knix median ns", json.dumps(benchmarks(reports, args.target, record["sha"])))
    verify_host(root, record, args.target, args.hyper_v)
    if args.hyper_v:
        print("Hyper-V guest diagnostics passed. Physical qualification remains separate.")
    else:
        print("Recorded checks passed. Host identity, live console and independent approval require separate review.")
