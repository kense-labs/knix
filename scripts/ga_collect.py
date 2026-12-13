"""Collect a finished Linux RC run for offline review without copying private workload data."""
import argparse
from pathlib import Path
import shutil
import tempfile

from ga_check import (TARGET, arithmetic_proof, cancellation_proof, checkpoint_proof, customer_pilot,
                      encode, inspect_payload, proofs, rate_proof, require, review_stability, strict_json)
from ga_archive import prior_history
from ga_preflight import replay, run_files
from ga_proofs import artifacts
from ga_source import ROOT
from ga_pilot import validate_release
from stability import LOGS


def collect(run, verified, dest, commit, previous=(), source=ROOT, prior_replay=None):
    require(not dest.exists(), "review directory already exists")
    require(previous, "provide intermediate pair checkpoints in observation order")
    root = run / "evidence"
    sources = {n: root / n for n in ("package.zip", "rebuild.json", "dependencies.json", "host.json",
        "standard-anchor.json", "exclusive-anchor.json", "pair-initial.json", "pair-final.json")}
    for mode in ("standard", "exclusive"):
        for name in ("knix", "knix-bootstrap", "concurrent.elf", "lifecycle.elf"):
            key = f"{mode}/build/{name}"
            sources[key] = root / key
        for name in LOGS:
            key = f"{mode}/evidence/{name}.jsonl"
            sources[key] = root / key
    sources.update(run_files(run))
    sources.update(artifacts(verified))
    sources.update({
        "pilot.json": run / "pilot/pilot.json",
        "expectations.json": run / "pilot/expectations.json",
        "measurements.json": run / "pilot/measurements.json",
    })
    with tempfile.TemporaryDirectory(dir=dest.parent) as scratch:
        review = Path(scratch) / "review"
        review.mkdir(mode=0o700)
        for key, path in sources.items():
            target = review / key
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)

        checkpoints = [strict_json(path.read_bytes()) for path in previous]
        (review / "pair-history.json").write_bytes(encode(checkpoints))

        def blob(key):
            return (review / key).read_bytes()

        def read(key):
            return strict_json(blob(key))

        binding, inventory = inspect_payload(blob("package.zip"), blob("rebuild.json"), TARGET, commit, False)
        if prior_replay is not None:
            prior_history(prior_replay, inventory, read("pair-initial.json"), checkpoints)
        replay(read, blob, binding, inventory, source)
        review_stability(read, blob, review.joinpath, inventory, commit)
        proofs(read, blob, binding, inventory)
        arithmetic_proof(read("slo-proof.json"))
        if "rate-proof.json" in sources:
            rate_proof(read("rate-proof.json"), read("slo-proof.json"))
        if "checkpoint-proof.json" in sources:
            checkpoint_proof(read("checkpoint-proof.json"), read("slo-proof.json"))
        if "cancellation-proof.json" in sources:
            cancellation_proof(read("cancellation-proof.json"), read("slo-proof.json"))
        pilot = read("pilot.json")
        customer_pilot(pilot["pilot_id"])
        measured = validate_release(pilot, inventory, pilot["pilot_id"], read("expectations.json"))
        require(encode(measured) == encode(read("measurements.json")), "pilot summary mismatch")
        review.rename(dest)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("run", "verified", "dest"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--source", type=Path, default=ROOT)
    parser.add_argument("--previous", type=Path, action="append", required=True,
                        help="intermediate pair.json, repeat in observation order")
    parser.add_argument("--prior-replay", type=Path, help="independently retained last pre-final replay")
    collect(**vars(parser.parse_args()))
