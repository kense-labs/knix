"""Run a pinned Windows package and CI suite on hardware or a Hyper-V guest."""
import argparse
from contextlib import redirect_stdout
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

import o24_windows_bash as bash

HOST_QUERY = """
$ErrorActionPreference = 'Stop'
$hostInfo = Get-CimInstance Win32_ComputerSystem
$cpu = @(Get-CimInstance Win32_Processor)
$os = Get-CimInstance Win32_OperatingSystem
$feature = Get-CimInstance Win32_OptionalFeature -Filter "Name='HypervisorPlatform'"
[ordered]@{
    model = $hostInfo.Model
    os = $os.Version
    boot = $os.LastBootUpTime.ToUniversalTime().ToString('o')
    cpu = @($cpu | ForEach-Object Name)
    hypervisor = $hostInfo.HypervisorPresent
    firmware = @($cpu | ForEach-Object VirtualizationFirmwareEnabled)
    vm_monitor = @($cpu | ForEach-Object VMMonitorModeExtensions)
    platform_feature = $feature.InstallState
} | ConvertTo-Json -Compress
"""


def check(path, expected):
    if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
        raise ValueError(f"SHA-256 mismatch for {path.name}")


def host():
    output = subprocess.check_output(["powershell.exe", "-NoProfile", "-NonInteractive",
                                      "-Command", HOST_QUERY], timeout=45)
    return json.loads(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("record", type=Path)
    parser.add_argument("package", type=Path, help="directory containing a single ZIP and its digest")
    parser.add_argument("suite", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--bundle", type=Path, help="previously staged Ubuntu files")
    parser.add_argument("--hyper-v", action="store_true", help="diagnostic guest run, never hardware evidence")
    parser.add_argument("--probe", action="store_true", help="record host state and verify inputs only")
    args = parser.parse_args()
    if os.name != "nt" or not __debug__:
        parser.error("use Windows Python with assertions enabled")
    tests = Path(__file__).resolve().parent
    record = json.loads(args.record.read_text())
    target = record["targets"]["windows-x64"]
    archive, = args.package.glob("*.zip")
    suite = args.suite.resolve()
    knix = suite / "knix.exe"
    digest = target["binaries"]["knix.exe"]
    check(archive, target["zip"])
    check(knix, digest)
    output = args.output.resolve()
    output.mkdir()
    (output / "binaries.sha256").write_text(f"{digest}  knix.exe\n")
    initial = host()
    metadata = dict(profile="hyper-v" if args.hyper_v else "physical",
                    sha=record["sha"], zip=target["zip"], host=initial,
                    date=datetime.now(timezone.utc).isoformat())
    print(json.dumps(metadata), flush=True)
    (output / "host.json").write_text(json.dumps(metadata, indent=2))
    if args.probe:
        return
    if args.hyper_v:
        if initial["hypervisor"] is not True or initial["model"] != "Virtual Machine":
            raise RuntimeError("expected a Hyper-V guest")
    elif initial["hypervisor"] is not False:
        raise RuntimeError("Windows hypervisor active or unknown")
    if not args.hyper_v and (not initial["firmware"] or any(value is not False for value in initial["firmware"])):
        print("Firmware-off condition unconfirmed. Results for diagnostic use only.", flush=True)

    def run(name, command, timeout, cwd=None):
        print(name, flush=True)
        with (output / (name + ".log")).open("wb") as log:
            subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, cwd=cwd,
                           check=True, timeout=timeout, env=dict(os.environ, GITHUB_SHA=record["sha"]))

    run("smoke", [sys.executable, tests / "package_smoke.py", args.package, record["sha"]], 120)
    run("controller-exit", [sys.executable, tests / "windows_controller_exit.py", suite], 90)
    names = ["windows-admission-test.exe", "knix.exe", "hello-x86-64.elf", "hello-aarch64.elf",
             "dynamic-x86-64.elf", "static-musl-x86-64.elf", "interpreter.so", "files-x86-64.elf"]
    run("admission", [suite / name for name in names], 1800, suite)
    print("Bash", flush=True)
    with TemporaryDirectory() as tmp, (output / "bash.log").open("w") as log, redirect_stdout(log):
        bundle = args.bundle.resolve() if args.bundle else Path(tmp)
        if not args.bundle:
            bash.stage_guest(bundle)
        for name, (_, expected) in bash.FILES.items():
            check(bundle / name, expected)
        bash.check_workloads(knix, suite / "terminal-x86-64.elf", bundle)
        for i in range(1, 11):
            with TemporaryDirectory() as work:
                bash.pipeline(knix, bundle, Path(work))
            print(f"pipeline and reopen passed {i}/10", flush=True)
    run("lifecycle", [sys.executable, tests / "o23_lifecycle.py", suite / "o23-lifecycle-x86-64.elf",
                      "--knix", knix, "--repeat", "100", "--report", output / "lifecycle.jsonl"], 3600)
    shell = ["pwsh", "-NoProfile"]
    if args.hyper_v:
        # Only this process runs the local benchmark from the verified payload.
        shell = ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "RemoteSigned"]
    for i in range(1, 4):
        run(f"benchmark-{i}", [*shell, "-File", tests / "benchmark/windows.ps1",
                               "-Samples", "31", "-Report", output / f"benchmark-{i}.json"], 1800, suite)
    check(knix, digest)
    final = host()
    (output / "host-end.json").write_text(json.dumps(final, indent=2))
    if final != initial:
        raise RuntimeError("host state changed")
    print("Automated checks finished. Record live console observations separately.", flush=True)


if __name__ == "__main__":
    main()
