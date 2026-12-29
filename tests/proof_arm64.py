"""Replay generated proofs with CBMC's ARM64 model and bind the Linux ARM64 package."""
import argparse
import gzip
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from proof_bundle import checksum, digest, encode, match, snapshot
from proof_release import package

ROOT = Path(__file__).resolve().parents[1]
TARGET = "linux-arm64"


def bind(record, baseline, build):
    match(record["target"], TARGET, "platform")
    match(baseline["kind"], "knix-release-proofs", "release proof type")
    for key in ("commit", "dirty"):
        match(record[key], baseline[key], key)
    bundle = baseline["proof_bundle"]
    match(digest(encode(bundle)), baseline["proof_bundle_sha256"], "proof bundle")
    match(record["source_sha256"], bundle["source_sha256"], "sources")
    match(checksum(build / "knix.c"), bundle["generated"]["linux"], "ARM64 generated C")
    for name in ("knix", "knix-bootstrap"):
        match(checksum(build / name), record["matches"][name], name)
        header = (build / name).read_bytes()[:20]
        match(header[:6], b"\x7fELF\x02\x01", "ELF64 little endian")
        match(header[18:20], b"\xb7\x00", "AArch64")
    return bundle


def audit(logs):
    if not logs:
        raise ValueError("empty proof run")
    for name, text in logs.items():
        if "Adding CPROVER library (arm64)" not in text.splitlines():
            raise ValueError(f"missing ARM64 model in {name}")


def run(args, work):
    baseline = json.loads(args.baseline.read_bytes())
    record, binding = package(args.candidate, TARGET, args.commit, args.allow_development)
    bundle = bind(record, baseline, args.build)
    match(snapshot(work), record["sources"], "ARM64 input inventory")
    for suite in ("formal", "entry_proof", "workspace_proof"):
        shutil.copytree(ROOT / "tests" / suite, work / "tests" / suite)
    for name in ("contracts.k", "mount_matrix.py"):
        shutil.copyfile(ROOT / "tests" / name, work / "tests" / name)
    match(checksum(work / "tests/contracts.k"), bundle["contracts_sha256"], "contracts")
    wrapper = work / "arm64-cbmc"
    wrapper.write_text('#!/bin/sh\nexec "$REAL_CBMC" --arch arm64 "$@"\n')
    wrapper.chmod(0o700)
    solver = Path(shutil.which(os.environ.get("CBMC", "cbmc"))).resolve()
    compiler = Path(os.environ["K"]).resolve(strict=True)
    subprocess.run(["make", "build-inputs", f"K={compiler}"], cwd=work, check=True)
    env = dict(os.environ, REAL_CBMC=str(solver), CBMC=str(wrapper), K=str(compiler))
    for suite in ("formal", "entry_proof"):
        subprocess.run(["sh", f"tests/{suite}/check.sh"], cwd=work, env=env, check=True)
    subprocess.run([sys.executable, "tests/workspace_proof/selection.py", "build/formal/linux/controller.c"],
                   cwd=work, env=env, check=True)
    out = work / "build"
    for suite in ("formal", "entry-proof"):
        match(checksum(out / suite / "linux/controller.c"), bundle["generated"]["linux"], suite)
    reports = {}
    for suite, reference in bundle["reports"].items():
        path = "workspace-proof/selection.json" if suite == "selection" else suite + "/report.json"
        reports[suite] = json.loads((out / path).read_bytes())
        match(reports[suite], reference, suite + " report")
    logs = {p.relative_to(out).as_posix(): p.read_text() for p in out.rglob("*.log")}
    match(set(logs), {k for k in baseline["log_sha256"] if not k.startswith("delivery-proof/")}, "logs")
    audit(logs)
    result = dict(schema=1, kind="knix-arm64-proof", target=TARGET, dirty=record["dirty"], binding=binding,
                  baseline_sha256=checksum(args.baseline), controller_c=bundle["generated"]["linux"],
                  files=record["matches"], reports=reports, arch="arm64", solver_sha256=checksum(solver),
                  generator_sha256=checksum(compiler), auditor_sha256=checksum(Path(__file__)),
                  log_sha256={k: digest(v.encode()) for k, v in logs.items()})
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / "solver-logs.json.gz").write_bytes(gzip.compress(encode(logs), mtime=0))
    (args.output / "report.json").write_bytes(encode(result))
    print("verified", TARGET, len(logs), "ARM64 solver logs")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("candidate", "baseline", "build", "output"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--allow-development", action="store_true")
    with tempfile.TemporaryDirectory() as directory:
        run(parser.parse_args(), Path(directory))
