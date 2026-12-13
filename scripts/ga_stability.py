"""Run both Linux O34 modes with one package. Smoke runs never qualify."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import time
import zipfile

ROOT = Path(__file__).resolve().parents[1]
TESTS = ROOT / "tests"
sys.path.insert(0, str(TESTS))
from delivery import encode, inspect_payload, sha
from qualification import require
from stability import audit, checkpoint, matrix, smoke_summary
from stability_pair import bind

MODES = ("standard", "exclusive")


def save(path, data):
    with path.open("xb") as stream:
        stream.write(encode(data))


def command(folder, mode, tool, log, *flags):
    build = folder / "build"
    fixture = "lifecycle.elf" if tool in ("soak", "o23_lifecycle") else "concurrent.elf"
    return [sys.executable, "-u", TESTS / (tool + ".py"), build / fixture, "--knix", build / "knix",
            "--report", folder / "evidence" / (log + ".jsonl"), *flags,
            *(["--exclusive"] if mode == "exclusive" else [])]


def prepare(args):
    require(platform.system() == "Linux" and os.getuid() != 0 and os.sysconf("SC_PAGE_SIZE") == 4096,
            "need an unprivileged Linux host with 4 KiB pages")
    target = {"aarch64": "linux-arm64", "x86_64": "linux-x64"}[platform.machine()]
    archive, = args.package.glob("*.zip")
    data = archive.read_bytes()
    raw = (args.package / "rebuild.json").read_bytes()
    _, inventory = inspect_payload(data, raw, target, args.commit, args.development)
    require((args.package / "dependencies.json").read_bytes() == encode(inventory), "wrong inventory")
    root = args.out
    root.mkdir(mode=0o700)
    (root / "package.zip").write_bytes(data)
    (root / "rebuild.json").write_bytes(raw)
    save(root / "dependencies.json", inventory)
    save(root / "host.json", dict(system=platform.system(), arch=platform.machine(), kernel=platform.release(),
                                  uid=os.getuid(), page_bytes=os.sysconf("SC_PAGE_SIZE"), pid=os.getpid(),
                                  dev=json.loads(raw)["dirty"], smoke=args.smoke, started_ns=time.time_ns()))
    with zipfile.ZipFile(root / "package.zip") as package:
        inputs = {name: package.read(name) for name in ("knix", "knix-bootstrap")}
    for name in ("concurrent.elf", "lifecycle.elf"):
        inputs[name] = (args.fixtures / name).read_bytes()
    for mode in MODES:
        folder = root / mode
        build = folder / "build"
        build.mkdir(parents=True)
        (folder / "evidence").mkdir()
        for name, content in inputs.items():
            (build / name).write_bytes(content)
            (build / name).chmod(0o500)
        subprocess.run(command(folder, mode, "concurrency", "concurrency"), check=True, timeout=240)
        matrix(list(map(json.loads, (folder / "evidence/concurrency.jsonl").read_bytes().splitlines())))
        subprocess.run(command(folder, mode, "endurance", "preflight", "--preflight"), check=True, timeout=90)
    return inventory, {name: sha(content) for name, content in inputs.items()}


def run(args):
    inventory, hashes = prepare(args)
    root = args.out
    jobs = {}
    anchors = {}
    start = time.monotonic()
    limits = (("o23_lifecycle", "repeat", 43200, "--repeat", "2" if args.smoke else "10000"),
              ("soak", "resident", 259400, "--seconds", "30" if args.smoke else "259200"),
              ("endurance", "endurance", 605000, *(["--preflight"] if args.smoke else [])))
    with ExitStack() as stack:
        try:
            for mode in MODES:
                for tool, name, limit, *flags in limits:
                    folder = root / mode
                    log = stack.enter_context((folder / (name + ".log")).open("xb"))
                    proc = subprocess.Popen(command(folder, mode, tool, name, *flags),
                                            stdout=log, stderr=subprocess.STDOUT)
                    jobs[mode + "/" + name] = (proc, 300 if args.smoke else limit)
            save(root / "jobs.json", {name: p.pid for name, (p, _) in jobs.items()})
            while True:
                pending = False
                for name, (p, deadline) in jobs.items():
                    status = p.poll()
                    require(status in (0, None), f"{name} failed with {status}")
                    if status is None:
                        require(time.monotonic() - start < deadline, f"{name} overdue")
                        pending = True
                if not args.smoke and not anchors:
                    files = [root / mode / "evidence" / (name + ".jsonl")
                             for mode in MODES for _, name, *_ in limits]
                    if all(path.exists() and path.stat().st_size for path in files):
                        for mode in MODES:
                            folder = root / mode
                            anchor = audit(folder / "evidence", folder / "build",
                                               partial=True, exclusive=mode == "exclusive")
                            require(anchor["inputs"] == hashes, "changed inputs")
                            save(root / (mode + "-anchor.json"), anchor)
                            anchors[mode] = anchor
                        save(root / "pair-initial.json", bind(inventory, *anchors.values(), True))
                    else:
                        require(time.monotonic() - start < 180, "missing initial samples")
                if not pending:
                    break
                time.sleep(1 if not anchors else 15)
        finally:
            for p, _ in jobs.values():
                if p.poll() is None:
                    p.terminate()
            for p, _ in jobs.values():
                try:
                    p.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
    if args.smoke:
        modes = {}
        for mode in MODES:
            folder = root / mode
            data, record = checkpoint(folder / "evidence", folder / "build", False)
            require(record["inputs"] == hashes, "changed smoke inputs")
            modes[mode] = smoke_summary(data, record, mode == "exclusive")
        save(root / "smoke.json", dict(status="SMOKE_ONLY", inputs=hashes,
                                      zip_sha256=inventory["zip_sha256"], modes=modes))
        return
    reports = []
    for mode in MODES:
        folder = root / mode
        reports.append(audit(folder / "evidence", folder / "build", previous=anchors[mode],
                             exclusive=mode == "exclusive"))
    save(root / "pair-final.json", bind(inventory, *reports, False))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("package", "fixtures", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--smoke", action="store_true")
    parser.add_argument("--development", action="store_true")
    options = parser.parse_args()
    if not __debug__:
        parser.error("assertions required")
    run(options)
