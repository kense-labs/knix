"""Compare individual CBMC properties across the x64 and ARM64 release proof runs."""
import gzip
import hashlib
import json
from pathlib import Path
import re
import sys


def read(report):
    hashes = json.loads(report.read_bytes())["log_sha256"]
    logs = json.loads(gzip.decompress(report.with_name("solver-logs.json.gz").read_bytes()))
    if {k: hashlib.sha256(v.encode()).hexdigest() for k, v in logs.items()} != hashes:
        raise ValueError("invalid solver archive")
    return logs


def properties(text, arch):
    if re.findall(r"^Adding CPROVER library \(([^)]+)\)$", text, re.M) != [arch]:
        raise ValueError("unexpected solver model")
    rows = []
    for line in text.splitlines():
        if line.startswith("[") and line.endswith((": SUCCESS", ": FAILURE", ": SATISFIED")):
            # The workspace harness is invoked with its absolute checkout path.
            rows.append(re.sub(r"\] file /.*?/tests/workspace_proof/", "] file tests/workspace_proof/", line))
    if not rows:
        raise ValueError("empty property set")
    return sorted(rows)


def compare(base, arm):
    reference = {k: v for k, v in base.items() if not k.startswith("delivery-proof/")}
    if not reference or reference.keys() != arm.keys():
        raise ValueError("different proof suites")
    count = 0
    for key, text in reference.items():
        expected = properties(text, "x86_64")
        if properties(arm[key], "arm64") != expected:
            raise ValueError(f"different properties or verdicts in {key}")
        count += len(expected)
    return count


if __name__ == "__main__":
    original, replay = map(Path, sys.argv[1:])
    print(compare(read(original), read(replay)), "matching property results including negative controls")
