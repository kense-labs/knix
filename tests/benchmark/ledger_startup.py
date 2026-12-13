"""Interleave interpreter, imports and full SQLite demo launches on the same ZIP."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import shutil
from statistics import median
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ga_pilot import MODES, contents, digest, execute
from launch import percentiles
from package_smoke import stage
from pilot_ledger_reference import reference
from qualification import require

CASES = ("empty", "imports", "ledger")
OPTIONS = ("default", "no_site")
ROUNDS = 101
IMPORTS = "from pathlib import Path; import sqlite3, sys, time"


def sequence():
    for i in range(ROUNDS):
        for mode in MODES[i % 3:] + MODES[:i % 3]:
            for case in CASES[i % 3:] + CASES[:i % 3]:
                for option in (OPTIONS if i % 2 == 0 else reversed(OPTIONS)):
                    yield i, mode, case, option


def arguments(case, option):
    flags = ["-I", "-B"] + (["-S"] if option == "no_site" else [])
    if case == "ledger":
        return flags + ["pilot_ledger.py", "run"]
    return flags + ["-c", "pass" if case == "empty" else IMPORTS]


def audit(rows, inventory, expected):
    header, *events = rows
    require(header == dict(schema=1, zip_sha256=inventory["zip_sha256"],
                           controller=inventory["files"]["knix"]["sha256"],
                           bootstrap=inventory["files"]["knix-bootstrap"]["sha256"],
                           reference=expected), "different demo or package")
    require(len(events) == ROUNDS * len(MODES) * len(CASES) * len(OPTIONS), "incomplete comparison")
    empty = dict(stdout=sha256(b"").hexdigest(), workspace=expected["dataset"])
    samples = {(m, c, o): [] for m in MODES for c in CASES for o in OPTIONS}
    clock = events[0]["timing"]
    require(clock in ("pidfd", "waitid"), "unsupported clock")
    for row, (i, mode, case, option) in zip(events, sequence()):
        require((row["round"], row["mode"], row["case"], row["option"]) == (i, mode, case, option)
                and row["argv"] == arguments(case, option), "unexpected launch order or arguments")
        result = expected["run"] if case == "ledger" else empty
        require(row["input_workspace"] == expected["dataset"] and row["exit"] == 0
                and row["stderr"] == empty["stdout"] and row["timing"] == clock
                and all(row[k] == v for k, v in result.items()), "different outcome or timing")
        samples[mode, case, option].append(row["elapsed_ns"])
    summary = {}
    for mode in MODES:
        summary[mode] = {}
        for case in CASES:
            a, b = (samples[mode, case, opt] for opt in OPTIONS)
            summary[mode][case] = dict(default=percentiles(a), no_site=percentiles(b),
                median_saved_ns=median(x-y for x, y in zip(a, b)),
                faster_pairs=sum(x > y for x, y in zip(a, b)))
    return dict(status="ENGINEERING_ONLY", clock=clock, rounds=ROUNDS, modes=summary)


def measure(spec, package, out):
    require(spec["image"] == "/usr/bin/python3" and spec["run"] == arguments("ledger", "default"),
            "expected demo Python command")
    expected = reference(spec)
    source = Path(spec["data"])
    archive, = package.glob("*.zip")
    inventory = json.loads((package / "dependencies.json").read_bytes())
    out.mkdir(mode=0o700)
    path = out / "events.jsonl"
    with tempfile.TemporaryDirectory() as tmp, path.open("x") as stream:
        binary, meta = stage(package, Path(tmp) / "install")
        header = dict(schema=1, zip_sha256=digest(archive), controller=digest(binary),
                      bootstrap=digest(binary.with_name("knix-bootstrap")), reference=expected)
        print(json.dumps(header), file=stream, flush=True)
        for i, mode, case, option in sequence():
            with tempfile.TemporaryDirectory(dir=tmp) as folder:
                work = Path(folder) / "work"
                shutil.copytree(source, work)
                argv = arguments(case, option)
                row = execute(dict(spec, run=argv), binary, mode, work, "run", expected["dataset"])
                print(json.dumps(dict(row, round=i, mode=mode, case=case, option=option, argv=argv)),
                      file=stream, flush=True)
        require(contents(source) == expected["dataset"] and digest(Path(spec["image"])) == expected["image"]
                and digest(archive) == header["zip_sha256"]
                and all(digest(binary.with_name(n)) == meta["files"][n] for n in ("knix", "knix-bootstrap")),
                "changed inputs")
    result = audit(list(map(json.loads, path.read_bytes().splitlines())), inventory, expected)
    (out / "summary.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("spec", "package", "out"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    measure(json.loads(args.spec.read_bytes()), args.package.resolve(), args.out)
