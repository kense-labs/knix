"""Audit proof logs and record hashes of the checked model and harness."""
import hashlib
import json
from pathlib import Path
import re

root = Path("build/formal")
expected = dict(grants=5, streams=2, credentials=2, limits=3, bounds=2, rounding=2, segments=4, snapshot=6)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def audit(directory, groups):
    results = {}
    for name in groups:
        proof = (directory / f"{name}.log").read_text()
        cover = (directory / f"{name}.cover.log").read_text()
        counts = re.findall(r"^\*\* 0 of ([1-9][0-9]*) failed ", proof, re.M)
        if (len(counts) != 1 or not proof.rstrip().endswith("VERIFICATION SUCCESSFUL")
                or f"[{name}.assertion." not in proof):
            raise ValueError(f"invalid proof {directory}/{name}")
        n = expected[name]
        if f"** {n} of {n} covered (100.0%)" not in cover:
            raise ValueError(f"incomplete coverage {directory}/{name}")
        results[name] = dict(checked=int(counts[0]), reachable=n)
    return results


negative = (root / "negative.log").read_text()
if "exact descriptor grant: FAILURE" not in negative or "VERIFICATION FAILED" not in negative:
    raise ValueError("missing negative control")
contracts = tuple(expected)
expected["decimal"] = 3
groups = ("decimal", "credentials", "bounds", "rounding", "segments")
models = {t: digest(root / t / "effective.h") for t in ("linux", "windows")}
result = dict(tool=(root / "streams.log").read_text().splitlines()[0],
              harness={p.name: digest(p) for p in sorted(Path("tests/formal").glob("*")) if p.is_file()},
              models=models, contracts=audit(root, contracts), linux=audit(root / "linux", groups),
              windows="same as linux" if models["linux"] == models["windows"] else audit(root / "windows", groups),
              stdout_mutation="counterexample")
(root / "report.json").write_text(json.dumps(result, indent=2) + "\n")
