"""Prepare unsigned GA checklists and a reproducible file inventory for owner review."""
import argparse
from pathlib import Path

from ga_check import (GATES, PRODUCT_REFS, TARGET, TRIALS, arithmetic_proof, cancellation_proof,
                      checkpoint_proof, check_rollback, concurrency_report, encode,
                      independent_review, inspect_payload, product_review, proofs,
                      performance, rate_proof, require, review_stability, runtime, sha, strict_json)
from ga_archive import prior_history
from ga_pilot import validate_release
from ga_dependencies import REPORTS, validate_complete as dependencies
from ga_models import ARTIFACTS
from ga_source import ROOT, verify as source_identity

FILES = (
    "package.zip rebuild.json reproduction.json dependencies.json host.json standard-anchor.json exclusive-anchor.json "
    "pair-initial.json pair-history.json pair-final.json resident-proof.json slo.json slo-proof.json release-proofs.json solver-logs.json.gz file-proof.json file-solver-logs.json.gz "
    "applications.json mounts.json host-vectors.elf package-vectors.json pilot.json expectations.json measurements.json "
    "delivery.json delivery.json.sig git.json exclusive.json "
    "sqlite-delete-exit.json sqlite-delete-timeout.json sqlite-wal-exit.json sqlite-wal-timeout.json"
).split()


def write(path, value):
    with path.open("xb") as stream:
        stream.write(encode(value))


def prepare(root, commit, draft=False, source=ROOT, prior_replay=None):
    def read(name):
        return strict_json((root / name).read_bytes())
    binding, inv = inspect_payload((root / "package.zip").read_bytes(), (root / "rebuild.json").read_bytes(),
                                   TARGET, commit, False)
    require(encode(inv) == (root / "dependencies.json").read_bytes(), "inventory mismatch")
    retained = []
    if prior_replay is not None:
        retained = prior_history(prior_replay, inv, read("pair-initial.json"), read("pair-history.json"))
    if draft:
        for gate, (_, checks) in GATES.items():
            row = dict(gate=gate, binding=binding, checks={key: "PENDING" for key in checks.split()})
            if gate in PRODUCT_REFS:
                row.update(dict.fromkeys(PRODUCT_REFS[gate], ""))
            if gate == "O31":
                row.update(target=TARGET, version="rc-" + commit[:12], support_from="", support_until="",
                           page_bytes=4096, trusted_offline=True, non_root=True, bare_metal=True)
            if gate == "O34":
                row["checkpoint_sha256"] = retained
            if gate == "O35":
                row.update(target=TARGET, review_ref="", findings=None)
            if gate in ("O36", "O37", "O40"):
                row.update(pilot_id="")
            if gate == "O39":
                row.update(previous_controller="", previous_commit="", previous_zip_sha256="")
            write(root / (gate + ".json"), row)
        write(root / "slo.json", dict(samples=None, max_p99_ns=None, min_jobs_sec=None,
                                      max_rss_bytes=None, max_recovery_ms=None))
        return
    names = [*FILES, *REPORTS, *ARTIFACTS, "runtime.json"]
    names.extend(name + ".log" for trials in TRIALS.values() for name, _, _ in trials)
    for gate, (_, checks) in GATES.items():
        row = read(gate + ".json")
        require(row["gate"] == gate and row["binding"] == binding and
                row["checks"] == {k: "PASS" for k in checks.split()}, gate + " not confirmed")
        require((root / (gate + ".log")).read_bytes().strip(), gate + " empty log")
        if gate in PRODUCT_REFS:
            product_review(gate, row, commit, read)
        if gate in ("O32", "O33"):
            runtime(gate, read, lambda n: (root / n).read_bytes(), binding, previous_controller=None)
        if gate == "O35":
            independent_review(row, commit, source)
            proofs(read, lambda n: (root / n).read_bytes(), binding, inv)
        names.extend((gate + ".json", gate + ".log"))
    source_identity(read("rebuild.json"), source)
    dependencies(read, inv)
    check_rollback((root / "O39.log").read_bytes(), inv, read("runtime.json"), read("O39.json"))
    pilot = read("O36.json")["pilot_id"]
    require(read("O37.json")["pilot_id"] == pilot, "pilot mismatch")
    measured = validate_release(read("pilot.json"), inv, pilot, read("expectations.json"))
    require(encode(measured) == encode(read("measurements.json")), "measurement mismatch")
    limits = read("slo.json")
    performance(measured, limits)
    arithmetic_proof(read("slo-proof.json"))
    if isinstance(limits["min_jobs_sec"], dict):
        rate_proof(read("rate-proof.json"), read("slo-proof.json"))
        names.append("rate-proof.json")
    if (root / "checkpoint-proof.json").is_file():
        checkpoint_proof(read("checkpoint-proof.json"), read("slo-proof.json"))
        names.append("checkpoint-proof.json")
    if (root / "cancellation-proof.json").is_file():
        cancellation_proof(read("cancellation-proof.json"), read("slo-proof.json"))
        names.append("cancellation-proof.json")
    review_stability(read, lambda n: (root / n).read_bytes(), root.joinpath, inv, commit, approval=read("O34.json"))
    concurrency_report(read, root.joinpath, inv)
    files = {name: sha((root / name).read_bytes()) for name in names}
    write(root / "rc.json", dict(schema=1, target=TARGET, commit=commit, files=files, slo=limits))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--draft", action="store_true")
    parser.add_argument("--source", type=Path, default=ROOT)
    parser.add_argument("--prior-replay", type=Path, help="independently retained last pre-final replay")
    args = parser.parse_args()
    prepare(args.evidence, args.commit, args.draft, args.source, args.prior_replay)
