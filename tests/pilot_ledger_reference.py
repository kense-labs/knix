"""Compute an independent SQLite demo reference, without executing the workload or Knix."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import shutil
import sqlite3
import tempfile

from ga_pilot import contents, digest, fingerprint
from qualification import require


def reference(spec):
    require(spec["pilot_id"] == "engineering-sqlite-demo", "demo only")
    source = Path(spec["data"])
    require((source / "data").read_text().splitlines() == [str(i) for i in range(1, 129)],
            "expected the fixed 128-row fixture")
    require(digest(source / "pilot_ledger.py") == digest(Path(__file__).with_name("pilot_ledger.py")),
            "unexpected demo program")
    expected = dict(schema=1, pilot_id=spec["pilot_id"], image=digest(Path(spec["image"])),
                    dataset=contents(source), spec_sha256=fingerprint(spec))
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp) / "work"
        shutil.copytree(source, work)
        # Use a recursive CTE and a clean second transaction. No journal interruption
        # or recovery code from the program under test is used by this reference.
        db = sqlite3.connect(work / "ledger.db")
        try:
            db.execute("CREATE TABLE ledger(amount INTEGER)")
            db.execute("WITH RECURSIVE nums(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM nums WHERE n<128) "
                       "INSERT INTO ledger SELECT n FROM nums")
            db.commit()
            for phase, delta in (("run", 0), ("recover", 1)):
                if delta:
                    db.execute("UPDATE ledger SET amount=2 WHERE rowid=1")
                    db.commit()
                total = 128 * 129 // 2 + delta
                require(db.execute("SELECT COUNT(*), SUM(amount) FROM ledger").fetchone() == (128, total),
                        "reference computation failed")
                expected[phase] = dict(stdout=sha256(f"(128, {total})\n".encode()).hexdigest(),
                                       workspace=contents(work))
        finally:
            db.close()
    return expected


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("spec", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    result = reference(json.loads(args.spec.read_bytes()))
    with args.output.open("x") as stream:
        print(json.dumps(result, indent=2), file=stream)
