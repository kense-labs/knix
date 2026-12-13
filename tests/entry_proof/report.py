"""Check entry proofs, negative controls and witnesses for both optimized targets."""
import hashlib
import json
from pathlib import Path
import re

root = Path("build/entry-proof")


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def audit(target):
    directory = root / target
    proof, cover, negative = [(directory / f"{name}.log").read_text()
                              for name in ("proof", "coverage", "negative")]
    counts = re.findall(r"^\*\* 0 of ([1-9]\d*) failed ", proof, re.M)
    if (len(counts) != 1 or not proof.rstrip().endswith("VERIFICATION SUCCESSFUL")
            or "exact entry admission: SUCCESS" not in proof
            or "entry committed only on success: SUCCESS" not in proof):
        raise ValueError(f"incomplete entry proof for {target}")
    if "** 4 of 4 covered (100.0%)" not in cover:
        raise ValueError(f"incomplete entry witnesses for {target}")
    if "exact entry admission: FAILURE" not in negative or "VERIFICATION FAILED" not in negative:
        raise ValueError(f"missing entry counterexample for {target}")
    return dict(tool=proof.splitlines()[0], checks=int(counts[0]), reachable=4,
                unconditional_entry="counterexample",
                model={name: sha(directory / name) for name in ("generated.h", "decision.h")})


files = [*Path("tests/entry_proof").glob("*"), Path("tests/formal/extract.py")]
report = dict(harness={str(p): sha(p) for p in sorted(files) if p.is_file()},
              linux=audit("linux"), windows=audit("windows"))
(root / "report.json").write_text(json.dumps(report, indent=2) + "\n")
