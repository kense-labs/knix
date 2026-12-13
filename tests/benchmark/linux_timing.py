"""Compare package and diagnostic Linux launches with an identical demo workspace."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
from time import monotonic_ns

from build_linux_timing import DETAIL, MARKS, SOURCE, sha
from ledger_startup import arguments, contents, reference, require, stage
from launch import percentiles

CASES = ("hello", "empty", "ledger")
BINARIES = ("package", "timed")


def sequence():
    for i in range(101):
        for case in CASES[i % 3:] + CASES[:i % 3]:
            for binary in BINARIES if i % 2 == 0 else reversed(BINARIES):
                yield i, case, binary


def audit(rows, inventory, expected, binding):
    header, *events = rows
    build = header["build"]
    detailed = build["marks"] == list(DETAIL)
    marks = DETAIL if detailed else MARKS
    require(build["binding"] == binding and build["marks"] == list(marks) and build["source"] == SOURCE
            and header["reference"] == expected and build["bootstrap"] == inventory["files"]["knix-bootstrap"]["sha256"]
            and header["example"] == inventory["files"]["example.elf"]["sha256"]
            and header["package"] == inventory["files"]["knix"]["sha256"]
            and header["package"] != build["binary"], "different build or inputs")
    require(len(events) == 606, "incomplete timings")
    summary = {case: {} for case in CASES}
    for row, (i, case, binary) in zip(events, sequence()):
        require((row["round"], row["case"], row["binary"]) == (i, case, binary), "wrong order")
        result = expected["run"] if case == "ledger" else dict(workspace=expected["dataset"],
            stdout=hashlib.sha256(b"hello from knix\n" if case == "hello" else b"").hexdigest())
        require(row["exit"] == (42 if case == "hello" else 0)
                and all(row[k] == v for k, v in result.items()), "wrong result")
        stats = summary[case]
        total = row["elapsed_ns"]
        stats.setdefault(binary, []).append(total)
        if binary == "timed":
            points = row["offset_ns"]
            require(len(points) == len(marks) and all(type(n) is int for n in points)
                    and 0 < points[0] and points == sorted(points) and points[-1] < total, "bad clock order")
            for name, a, b in zip(("before_main", *marks), [0, *points], [*points, total]):
                stats.setdefault(name, []).append(b-a)
            if detailed:
                elapsed = stats["dispatch"][-1]
                count, inside = row["events"], row["next_ns"]
                require(type(count) is int and type(inside) is int and 0 < count <= inside < elapsed,
                        "invalid event accounting")
                stats.setdefault("next", []).append(inside)
                stats.setdefault("outside_next", []).append(elapsed - inside)
                stats.setdefault("events", []).append(count)
        else:
            require("offset_ns" not in row, "unexpected diagnostic data")
    def summarize(key, values):
        ranks = percentiles(values)
        return {k.removesuffix("_ns"): v for k, v in ranks.items()} if key == "events" else ranks
    return {case: {key: summarize(key, values) for key, values in stats.items()} for case, stats in summary.items()}


def measure(package, timed, spec, out):
    expected = reference(spec)
    require(spec["image"] == "/usr/bin/python3" and spec["run"] == arguments("ledger", "default"), "wrong demo")
    inventory = json.loads((package / "dependencies.json").read_bytes())
    build = json.loads((timed / "build.json").read_bytes())
    require(sha(timed / "knix") == build["binary"] and sha(timed / "knix-bootstrap") == build["bootstrap"],
            "different timing build")
    out.mkdir(mode=0o700)
    path = out / "events.jsonl"
    with tempfile.TemporaryDirectory() as tmp, path.open("x") as stream:
        binary, _ = stage(package, Path(tmp) / "package", build["binding"]["commit"])
        archive, = package.glob("*.zip")
        require(sha(archive) == build["binding"]["zip_sha256"], "wrong ZIP")
        example = binary.with_name("example.elf")
        header = dict(package=sha(binary), build=build, reference=expected, example=sha(example))
        print(json.dumps(header), file=stream, flush=True)
        for i, case, variant in sequence():
            cmd = [binary if variant == "package" else timed / "knix", "run", "--timeout", "30000",
                   "--max-fds", "128", "--mem-limit", "256"]
            for directory in spec["libraries"]:
                cmd.extend(["--ro-dir", directory, directory])
            with tempfile.TemporaryDirectory(dir=tmp) as folder:
                work = Path(folder) / "work"
                shutil.copytree(spec["data"], work)
                require(contents(work) == expected["dataset"], "changed input")
                cmd.extend(["--rw", work, "--cwd", "/work", "--"])
                cmd.extend([example] if case == "hello" else [spec["image"], *arguments(case, "no_site")])
                start = monotonic_ns()
                p = subprocess.run(cmd, cwd=work, stdin=subprocess.DEVNULL, capture_output=True, timeout=45)
                elapsed = monotonic_ns() - start
                row = dict(round=i, case=case, binary=variant, elapsed_ns=elapsed, exit=p.returncode,
                           workspace=contents(work), stdout=hashlib.sha256(p.stdout).hexdigest())
                if variant == "timed":
                    prefix, *values = p.stderr.split()
                    require(prefix == b"knix-times", "unexpected diagnostic")
                    if build["marks"] == list(DETAIL):
                        *values, count, inside = values
                        row.update(events=int(count), next_ns=int(inside))
                    row["offset_ns"] = [int(v)-start for v in values]
                else:
                    require(not p.stderr, "unexpected package error")
                print(json.dumps(row), file=stream, flush=True)
    summary = audit(list(map(json.loads, path.read_bytes().splitlines())), inventory, expected, build["binding"])
    (out / "summary.json").write_text(json.dumps(summary, sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("package", "timed", "spec", "out"):
        parser.add_argument(key, type=Path)
    args = parser.parse_args()
    measure(args.package.resolve(), args.timed.resolve(), json.loads(args.spec.read_bytes()), args.out)
