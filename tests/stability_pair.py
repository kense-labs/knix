"""Audit both Linux workspace modes against one verified package, without pooling samples."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from delivery import encode, inspect_payload, sha
from qualification import require
from stability import audit


def bind(inventory, standard, exclusive, progress):
    target = inventory["target"]
    require(target in ("linux-x64", "linux-arm64"), "expected Linux package")
    require("workspace" not in standard and exclusive.get("workspace") == "exclusive", "mixed workspace modes")
    require(standard["inputs"] == exclusive["inputs"], "different binaries or fixtures")
    expected = "PREFIX_ONLY" if progress else "PASS"
    for report in (standard, exclusive):
        require(report["status"] == expected, "incomplete paired run")
        for name in ("knix", "knix-bootstrap"):
            require(report["inputs"][name] == inventory["files"][name]["sha256"], "package mismatch")
    return dict(schema=1, kind="knix-linux-workspace-pair", status=expected,
                target=target, commit=inventory["commit"], zip_sha256=inventory["zip_sha256"],
                rebuild_sha256=inventory["rebuild_sha256"], dependencies_sha256=sha(encode(inventory)),
                standard=standard, exclusive=exclusive)


def check_advance(previous, current):
    """Require at least one new sample and no backwards movement across both modes."""
    progressed = False
    for mode in ("standard", "exclusive"):
        before, after = previous[mode]["logs"], current[mode]["logs"]
        for name in ("repeat", "resident", "endurance"):
            first, last = before[name]["bytes"], after[name]["bytes"]
            require(type(first) is int and type(last) is int and first <= last, "reversed checkpoint")
            progressed |= last > first
    require(progressed, "checkpoint has no new samples")


def paired(args, *, checkpoints=(), rss=None):
    _, inventory = inspect_payload(args.archive.read_bytes(), args.rebuild.read_bytes(),
                                   args.target, args.commit, args.allow_development)
    require(args.inventory.read_bytes() == encode(inventory), "direct inventory mismatch")
    history = [json.loads(path.read_bytes()) for path in args.previous_pair]
    history.extend(checkpoints)
    for saved in history:
        require(saved == bind(inventory, saved["standard"], saved["exclusive"], True),
                "historical package mismatch")
    reports = []
    for directory, anchor, exclusive in ((args.standard, args.standard_anchor, False),
                                         (args.exclusive, args.exclusive_anchor, True)):
        previous = json.loads(anchor.read_bytes())
        mode = "exclusive" if exclusive else "standard"
        checkpoints = [item[mode] for item in history]
        if checkpoints:
            require(all(checkpoints[0]["logs"][k]["bytes"] >= v["bytes"] for k, v in previous["logs"].items()),
                    "paired checkpoint predates anchor")
        reports.append(audit(directory / "evidence", directory / "build", partial=args.progress,
                             previous=previous, exclusive=exclusive, history=checkpoints,
                             rss=rss.setdefault(mode, {}) if rss is not None else None))
    return bind(inventory, *reports, args.progress)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("archive", "rebuild", "inventory", "standard", "exclusive"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--target", required=True, choices=("linux-x64", "linux-arm64"))
    parser.add_argument("--commit", required=True)
    parser.add_argument("--standard-anchor", type=Path, required=True)
    parser.add_argument("--exclusive-anchor", type=Path, required=True)
    parser.add_argument("--previous-pair", type=Path, action="append", default=[],
                        help="replay a saved partial pair against the raw logs, oldest first")
    parser.add_argument("--allow-development", action="store_true")
    parser.add_argument("--progress", action="store_true")
    parser.add_argument("--save", type=Path)
    args = parser.parse_args()
    result = paired(args)
    if args.save:
        with args.save.open("xb") as file:
            file.write(encode(result))
    print(json.dumps(result))
