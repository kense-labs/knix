"""Check all seven numeric CLI grant updates in each optimized controller."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from extract import extract


def sha(data):
    return hashlib.sha256(data).hexdigest()


def mutate(header, name):
    if name in ("proof", "cover"):
        return header
    old, new = {
        "field": ("(*grant_g).max_fds_g =", "(*grant_g).max_procs_g ="),
        "range": (", 100, 259290000,", ", 99, 259290000,"),
        "reject": ("if ((uint8_t)(!ok_g)) {", "if (0) {"),
        "option": ('"--max-fds"', '"--max-fdx"'),
    }[name]
    if header.count(old) != 1:
        raise ValueError("mutation target changed")
    return header.replace(old, new)


def verify(target, source, directory, logs):
    arch = "arm64" if target.endswith("arm64") else "x86_64"
    header = extract(source.decode())
    directory.mkdir()
    results = {}
    for name, marker in (("proof", "VERIFICATION SUCCESSFUL"), ("cover", "** 12 of 12 covered (100.0%)"),
                         ("field", "exact grant update: FAILURE"), ("range", "correct interval: FAILURE"),
                         ("reject", "exact acceptance: FAILURE"), ("option", "exact option matching: FAILURE")):
        (directory / "dispatch.h").write_text(mutate(header, name))
        flags = (["-DWITNESSES", "--cover", "cover"] if name == "cover"
                 else ["--unwinding-assertions", "--unsigned-overflow-check", "--signed-overflow-check"])
        p = subprocess.run([os.environ.get("CBMC", "cbmc"), "--arch", arch, HERE / "dispatch.c",
                            "-I", directory.resolve(), "--function", "grants", "--unwind", "17", "--object-bits", "12",
                            "--drop-unused-functions", "--sat-solver", "cadical", *flags],
                           capture_output=True, text=True, timeout=120)
        text = (p.stdout+p.stderr).replace(str(HERE), "tests/grant_proof").replace(str(directory.resolve()), "model")
        if (p.returncode != (0 if name in ("proof", "cover") else 10) or marker not in text
                or f"Adding CPROVER library ({arch})" not in text):
            raise ValueError((target, name, text[-1250:]))
        logs[target + "/" + name] = text
        if name == "proof":
            count, = re.findall(r"^\*\* 0 of ([1-9][0-9]*) failed ", text, re.M)
            results[name] = int(count)
        else:
            results[name] = 12 if name == "cover" else "counterexample"
        print(target, name, results[name], flush=True)
    (directory / "dispatch.h").write_text(header)
    return dict(arch=arch, generated=sha(source), model=sha(header.encode()), results=results)


def collect(args):
    baseline = json.loads(args.baseline.read_bytes())
    arm = json.loads(args.arm.read_bytes())
    decimal = json.loads(args.decimal.read_bytes())
    if (decimal["baseline_sha256"] != sha(args.baseline.read_bytes()) or
            decimal["arm_sha256"] != sha(args.arm.read_bytes()) or
            arm["baseline_sha256"] != decimal["baseline_sha256"]):
        raise ValueError("mixed proof inputs")
    for arch in ("x86_64", "arm64"):
        for name, expected in (("coverage", 6), ("proof", 89), ("digit", "counterexample"),
                               ("upper", "counterexample"), ("lower", "counterexample")):
            if decimal["results"][arch + "/" + name] != expected:
                raise ValueError("unverified parser summary")
    logs, targets = {}, {}
    args.out.mkdir(parents=True, exist_ok=False)
    for target, path in (("linux-x64", args.linux), ("windows-x64", args.windows), ("linux-arm64", args.arm64)):
        source = path.read_bytes()
        expected = arm["controller_c"] if target == "linux-arm64" else baseline["packages"][target]["generated"]
        if sha(source) != expected:
            raise ValueError("mixed controller input")
        targets[target] = verify(target, source, args.out / target, logs)
    output = dict(schema=1, targets=targets, decimal_sha256=sha(args.decimal.read_bytes()),
                  files={name: sha((HERE / name).read_bytes()) for name in ("dispatch.c", "extract.py", "check.py")},
                  logs={name: sha(text.encode()) for name, text in logs.items()})
    (args.out / "logs.json.gz").write_bytes(gzip.compress(json.dumps(logs, sort_keys=True).encode(), mtime=0))
    (args.out / "report.json").write_text(json.dumps(output, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("linux", "windows", "arm64", "baseline", "arm", "decimal", "out"):
        parser.add_argument(name, type=Path)
    collect(parser.parse_args())
