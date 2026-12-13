"""Replay a Linux stability run and check whether unfinished jobs still belong to its driver."""
import argparse
import gzip
import json
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
from delivery import encode, sha
from qualification import require
from stability_pair import check_advance, paired


def running(proc, pid, command, parent=None):
    try:
        path = proc / str(pid)
        stat = (path / "stat").read_text().rsplit(")", 1)[1].split()
        argv = (path / "cmdline").read_bytes().split(b"\0")
        return (stat[0] not in ("Z", "X") and (parent is None or int(stat[1]) == parent)
                and any(arg.split(b"/")[-1] == command.encode() for arg in argv))
    except (OSError, ValueError, IndexError):
        return False


def live_jobs(root, report, proc=Path("/proc")):
    host = json.loads((root / "host.json").read_bytes())
    pids = json.loads((root / "jobs.json").read_bytes())
    driver = host["pid"]
    require(running(proc, driver, "ga_stability.py"), "driver unavailable, check logs and final report")
    active = {}
    names = {"resident": "soak.py", "repeat": "o23_lifecycle.py", "endurance": "endurance.py"}
    require(len(pids) == len(set(pids.values())) == 6, "expected six distinct child processes")
    for mode in ("standard", "exclusive"):
        for name, command in names.items():
            key = mode + "/" + name
            pid = pids[key]
            if running(proc, pid, command, driver):
                active[key] = pid
                continue
            if name == "repeat":
                require(report[mode]["rounds"] == 10000, key + " incomplete and not running")
            else:
                path = root / mode / "evidence" / (name + ".jsonl")
                n = report[mode]["logs"][name]["bytes"]
                last = json.loads(path.read_bytes()[:n].splitlines()[-1])
                expected = {"resident": ("seconds", 259200), "endurance": ("minutes", 10080)}
                field, value = expected[name]
                require(last.get("status") == "PASS" and last.get(field) == value,
                        key + " incomplete and not running")
    return active


def progress(root, commit, development, history, *, rss=None, saving=False):
    host = json.loads((root / "host.json").read_bytes())
    require(host["smoke"] is False, "short tests cannot qualify")
    final = root / "pair-final.json"
    args = argparse.Namespace(archive=root / "package.zip", rebuild=root / "rebuild.json",
        inventory=root / "dependencies.json", standard=root / "standard", exclusive=root / "exclusive",
        standard_anchor=root / "standard-anchor.json", exclusive_anchor=root / "exclusive-anchor.json",
        commit=commit, target={"x86_64": "linux-x64", "aarch64": "linux-arm64"}[host["arch"]],
        allow_development=development, progress=not final.exists(),
        previous_pair=[])
    checkpoints = [json.loads(path.read_bytes()) for path in (root / "pair-initial.json", *history)]
    for mode in ("standard", "exclusive"):
        require(checkpoints[0][mode] == json.loads((root / (mode + "-anchor.json")).read_bytes()),
                "paired launch mismatch")
    for previous, current in zip(checkpoints, checkpoints[1:]):
        check_advance(previous, current)
    report = paired(args, checkpoints=checkpoints, rss=rss)
    if saving or not args.progress:
        check_advance(checkpoints[-1], report)
    if args.progress:
        active = live_jobs(root, report)
    else:
        require(encode(report) == final.read_bytes(), "final report mismatch")
        active = {}
    return report, active


def archive(root, report, out):
    """Copy only bytes seen by the auditor, even while samples are appended."""
    require(not out.exists(), "archive already exists")
    with tempfile.TemporaryDirectory(dir=out.parent) as scratch:
        staged = Path(scratch) / "checkpoint"
        write_archive(root, report, staged)
        staged.rename(out)


def write_archive(root, report, out):
    out.mkdir(mode=0o700)
    for mode in ("standard", "exclusive"):
        files = {}
        for name, meta in report[mode]["logs"].items():
            filename = name + ".jsonl"
            with (root / mode / "evidence" / filename).open("rb") as stream:
                data = stream.read(meta["bytes"])
            require(len(data) == meta["bytes"] and sha(data) == meta["sha256"], "log changed " + filename)
            files[filename] = data.decode()
        (out / (mode + ".json.gz")).write_bytes(gzip.compress(encode(files), mtime=0))
    (out / "pair.json").write_bytes(encode(report))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--development", action="store_true")
    parser.add_argument("--previous", type=Path, action="append", default=[])
    parser.add_argument("--save", type=Path)
    parser.add_argument("--archive", type=Path, help="new directory for the report and exact log prefixes")
    opts = parser.parse_args()
    rss = {}
    report, active = progress(opts.root, opts.commit, opts.development, opts.previous, rss=rss,
                              saving=bool(opts.archive or opts.save))
    if opts.archive:
        archive(opts.root, report, opts.archive)
    if opts.save:
        with opts.save.open("xb") as out:
            out.write(encode(report))
    print(json.dumps(dict(status=report["status"], active=active, resident_rss=rss, modes={
        mode: {k: report[mode][k] for k in ("rounds", "resident_seconds", "batches")}
        for mode in ("standard", "exclusive")})))
