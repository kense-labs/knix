"""Recheck release proof archives against all three candidate ZIPs before handoff."""
import argparse
from pathlib import Path
import shutil
import tempfile

from ga_check import (TARGET, arithmetic_proof, cancellation_proof, checkpoint_proof, encode,
                      inspect_payload, proofs, rate_proof, resident_proof, require, strict_json)
from ga_models import ARTIFACTS
from ga_source import ROOT, verify as source_identity
from rebuild import snapshot

TARGETS = (TARGET, "windows-x64", "linux-arm64")


def artifacts(verified):
    files = {name: verified / name for name in (*ARTIFACTS, "release-proofs.json",
                                               "solver-logs.json.gz", "slo-proof.json", "resident-proof.json")}
    files["file-proof.json"] = verified / "file-vectors/report.json"
    files["file-solver-logs.json.gz"] = verified / "file-vectors/logs.json.gz"
    for name in ("rate-proof.json", "checkpoint-proof.json", "cancellation-proof.json"):
        if (verified / name).is_file():
            files[name] = verified / name
    return files


def audit(verified, records, bindings, inventory):
    files = artifacts(verified)

    def blob(name):
        return files[name].read_bytes()

    def read(name):
        return records[TARGET] if name == "rebuild.json" else strict_json(blob(name))

    release = read("release-proofs.json")
    bundle = release["proof_bundle"]
    require(set(release["packages"]) == set(TARGETS[:2]), "unexpected x64 proof scope")
    for target in TARGETS:
        proof = read("linux-arm64/report.json") if target == "linux-arm64" else release["packages"][target]
        record = records[target]
        require(proof["binding"] == bindings[target] and proof["files"] == record["matches"]
                and record["sources"] == records[TARGET]["sources"] and record["dirty"] is False
                and record["commit"] == release["commit"] and record["target"] == target,
                "proof package mismatch " + target)
        if target != "linux-arm64":
            require(proof["generated"] == bundle["generated"][target.split("-")[0]], "generated " + target)
    proofs(read, blob, bindings[TARGET], inventory)
    arithmetic_proof(read("slo-proof.json"))
    resident_proof(read("resident-proof.json"), read("slo-proof.json"))
    if "checkpoint-proof.json" in files:
        checkpoint_proof(read("checkpoint-proof.json"), read("slo-proof.json"))
    if "cancellation-proof.json" in files:
        cancellation_proof(read("cancellation-proof.json"), read("slo-proof.json"))
    if "rate-proof.json" in files:
        rate_proof(read("rate-proof.json"), read("slo-proof.json"))


def export_verified(verified, dest, records, bindings, inventory):
    """Publish only the proof files that passed replay from the staged copy."""
    require(not dest.exists(), "proof directory already exists")
    with tempfile.TemporaryDirectory(dir=dest.parent) as scratch:
        staged = Path(scratch) / "verified"
        for path in artifacts(verified).values():
            target = staged / path.relative_to(verified)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)
        audit(staged, records, bindings, inventory)
        staged.rename(dest)


def verify(candidates, verified, commit, source=ROOT, export=None):
    records, bindings, inventories = {}, {}, {}
    for target in TARGETS:
        folder = candidates / target
        archive, = folder.glob("*.zip")
        raw = (folder / "rebuild.json").read_bytes()
        bindings[target], inventories[target] = inspect_payload(archive.read_bytes(), raw, target, commit, False)
        require(encode(inventories[target]) == (folder / "dependencies.json").read_bytes(), "inventory " + target)
        records[target] = strict_json(raw)
    source_identity(records[TARGET], source)
    with tempfile.TemporaryDirectory() as work:
        require(snapshot(Path(work)) == records[TARGET]["sources"], "different build inputs")
    if export is None:
        audit(verified, records, bindings, inventories[TARGET])
    else:
        export_verified(verified, export, records, bindings, inventories[TARGET])
    return bindings


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidates", type=Path)
    parser.add_argument("verified", type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--source", type=Path, default=ROOT, help="trusted Git checkout of the candidate")
    parser.add_argument("--export", type=Path, help="new directory for replayed proof files")
    print(encode(verify(**vars(parser.parse_args()))).decode(), end="")
