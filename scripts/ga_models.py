"""Verify archived cross-model CBMC results attached to the release workflow."""
import gzip
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from compare_solver_logs import compare, properties
from delivery import encode, sha
from qualification import require

SUITES = ("linux-arm64", "decimal", "grants", "output", "output/vector", "output/table")
ARTIFACTS = tuple(f"{suite}/{name}" for suite in SUITES for name in (
    "report.json", "solver-logs.json.gz" if suite == "linux-arm64" else "logs.json.gz"))


def archived_suite():
    # Select by the trusted checkout used for replay, never by a candidate's
    # claims. The imported d6ae87e contracts predate the snapshot proofs.
    return sha((ROOT / "tests/contracts.k").read_bytes()) == (
        "ca5c4f848ee19d80d0c95ddb4ad2a3fdd0cc3b042495a004ba638cd64d428f10")


def property_count():
    return 924 if archived_suite() else 1431


def verdict(text):
    # Some harnesses capture trailing solver warnings on stderr.
    markers = [line for line in text.splitlines()
               if line.startswith("VERIFICATION ") or line.endswith("covered (100.0%)")]
    require(len(markers) == 1, "missing or conflicting CBMC verdict")
    return markers[0]


def property_digests(entries):
    """Pin each verdict and its complete sorted property list, omitting solver timings."""
    return {name: sha(encode([verdict(text), properties(text, "arm64" if "arm64" in name else "x86_64")]))
            for name, text in entries.items()}


def model_reference(suite):
    if not archived_suite():
        return json.loads((ROOT / "tests/release_models.json").read_bytes())[suite]
    folder = ROOT / "docs/evidence/ga-dev/ga-check/extended" / suite
    record = json.loads((folder / "report.json").read_bytes())
    prior = json.loads(gzip.decompress((folder / "logs.json.gz").read_bytes()))
    require({k: sha(v.encode()) for k, v in prior.items()} == record["logs"], "archived solver logs")
    record["properties"] = property_digests(prior)
    return record


def validate(read, blob, release, baseline_logs, parse):
    def logs(suite, report):
        arm = suite == "linux-arm64"
        path = suite + ("/solver-logs.json.gz" if arm else "/logs.json.gz")
        entries = parse(gzip.decompress(blob(path)))
        expected = report["log_sha256" if arm else "logs"]
        require({k: sha(text.encode()) for k, text in entries.items()} == expected, "solver archive " + suite)
        return entries

    base = sha(blob("release-proofs.json"))
    generated = release["proof_bundle"]["generated"]
    arm = read("linux-arm64/report.json")
    require(arm["kind"] == "knix-arm64-proof" and arm["target"] == "linux-arm64"
            and arm["arch"] == "arm64" and arm["baseline_sha256"] == base
            and arm["binding"]["commit"] == release["commit"] and arm["dirty"] is release["dirty"]
            and arm["controller_c"] == generated["linux"] and arm["reports"] == release["proof_bundle"]["reports"]
            and arm["auditor_sha256"] == sha((ROOT / "tests/proof_arm64.py").read_bytes()), "ARM model inputs")
    replay = logs("linux-arm64", arm)
    require(compare(baseline_logs, replay) == property_count(), "ARM property count")
    for name, text in replay.items():
        require(verdict(text) == verdict(baseline_logs[name]), "ARM verdict mismatch")

    # Compare every individual verdict to the recorded model regression set.
    # Runtime paths and solver timings are excluded by properties().
    for suite in SUITES[1:]:
        report = read(suite + "/report.json")
        if suite == "grants":
            require(report["decimal_sha256"] == sha(blob("decimal/report.json")), "parser inputs")
        else:
            key = "baseline_sha256" if suite == "decimal" else "release_sha256"
            require(report[key] == base and report["arm_sha256"] == sha(blob("linux-arm64/report.json")),
                    "mixed release models")
        old = model_reference(suite)
        require(report["files"] == old["files"], "model harness changed")
        folder = {"decimal": "decimal_proof", "grants": "grant_proof"}.get(suite, "output_proof")
        for filename, digest in old["files"].items():
            path = ROOT / "tests" / ("formal" if filename == "decimal.py" else folder) / filename
            require(sha(path.read_bytes()) == digest, "checkout differs from proof harness")
        if suite == "decimal":
            require(report["results"] == old["results"] and report["model_sha256"] == old["model_sha256"],
                    "parser regression")
        else:
            for name, target in old["targets"].items():
                target["generated"] = generated[name.split("-")[0]]
            require(encode(report["targets"]) == encode(old["targets"]), "changed model " + suite)
        observed = logs(suite, report)
        require(observed.keys() == old["properties"].keys(), "missing proof obligations")
        for name, digest in property_digests(observed).items():
            require(digest == old["properties"][name], "different CBMC verdicts " + suite + "/" + name)
