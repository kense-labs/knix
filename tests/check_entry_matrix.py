"""Check complete entry coverage and bind each result to the rebuilt executable."""
import json
from pathlib import Path
import sys

TRANSCRIPT = "daa2a484be0893fbf2fd7e0456e0df27c841aa5a1abda113bfd1221c70e83972"


def check(row, record):
    controller = "knix.exe" if record["target"] == "windows-x64" else "knix"
    positions = sum(range(1, 33))
    counts = dict(accepted=2 * positions, rejected=3 * positions - 1)
    if row != dict(schema=1, controller=record["matches"][controller], transcript=TRANSCRIPT,
                   counts={"62": counts, "183": counts}):
        raise ValueError("incomplete or mismatched ELF entry matrix for " + record["target"])


if __name__ == "__main__":
    if len(sys.argv) == 3:
        check(*(json.loads(Path(p).read_bytes()) for p in sys.argv[1:]))
    else:
        data = Path(__file__).resolve().parents[1] / "docs/evidence/ga-dev/provenance"
        records = json.loads((data / "rebuild.json").read_bytes())["targets"]
        results = json.loads((data / "entry-matrix.json").read_bytes())
        if results.keys() != records.keys() or len(results) != 4:
            raise ValueError("missing platform")
        for target, row in results.items():
            check(row, dict(records[target], target=target))
    print("entry matrix matches rebuilt controller and expected transcript")
