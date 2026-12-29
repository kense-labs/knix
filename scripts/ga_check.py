"""Recompute Linux x64 GA readiness from signed evidence. Never publishes."""
import argparse
from datetime import date
import gzip
import json
from pathlib import Path
import re
import subprocess
import sys
import zipfile
import zlib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from delivery import encode, inspect_payload, sha, verify
from qualification import applications, require
import mount_matrix
from stability_pair import bind, check_advance, paired
from stability import SAMPLING, matrix
from ga_reproduce import validate as reproduction
from ga_source import verify as source_identity, verify_fixes
from ga_dependencies import validate_complete as dependencies
from ga_models import archived_suite, property_count, validate as extended_models
from ga_operator import replay as replay_operator
from package_vectors import check as vectors
from ga_pilot import timing_summary, validate as validate_pilot, validate_release
from ga_arithmetic import rank_index, throughput_ok
from ga_arithmetic_proof import validate as arithmetic_proof
from ga_cancellation_proof import validate as cancellation_proof
from ga_rate_proof import validate as rate_proof
from ga_checkpoint_proof import validate as checkpoint_proof
from ga_resident_proof import validate as resident_proof
from audit_sqlite import check_case, check_exclusive
from check_entry_matrix import check as check_entry
from compare_solver_logs import properties
from test_git_recovery import audit_pair as git_recovery

TARGET = "linux-x64"
# Each row names the accountable role and the checklist it attests to.
GATES = {
    "O31": ("product", "scope platform support_period"),
    "O32": ("runtime", "diagnostics redaction exit_classification"),
    "O33": ("runtime", "policy_validation policy_changes audit"),
    "O34": ("test", "bare_metal cleanup persistence"),
    "O35": ("review", "formal_scope independent_review high_critical_closed"),
    "O36": ("pilot", "customer_workload native_comparison cancellation recovery"),
    "O37": ("performance", "same_host baseline approved_slo"),
    "O38": ("release", "reproducibility sbom licenses provenance withdrawal"),
    "O39": ("operations", "offline_install upgrade interruption rollback config workspace"),
    "O40": ("product", "distribution support_contact incident_response pilot_acceptance"),
}


PRODUCT_REFS = {
    "O31": ("support_scope_ref", "exit_conditions_ref"),
    "O40": ("distribution_authorization_ref", "support_contact_ref",
            "incident_response_ref", "pilot_acceptance_ref"),
}


def customer_pilot(pilot):
    require(isinstance(pilot, str) and pilot.isprintable() and pilot.strip() == pilot
            and pilot.casefold() not in ("", "pending", "tbd", "n/a")
            and not pilot.casefold().startswith("engineering-"), "unconfirmed customer pilot")
    return pilot


def reference(record, field):
    value = record.get(field)
    require(isinstance(value, str) and value.isprintable() and value.strip() == value
            and value.upper() not in ("", "PENDING", "TBD", "N/A"), "invalid " + field)
    return value


def independent_review(record, commit, source):
    reference(record, "review_ref")
    require(record["target"] == TARGET, "wrong review target")
    findings = record["findings"]
    require(isinstance(findings, list), "missing review findings")
    seen, fixes = set(), set()
    closed = 0
    for item in findings:
        require(isinstance(item, dict) and set(item) == {
            "id", "target", "severity", "owner_ref", "fix_commit", "retest", "disposition"
        }, "invalid review finding")
        identity = reference(item, "id")
        require(identity not in seen, "duplicate review finding")
        seen.add(identity)
        reference(item, "owner_ref")
        require(item["target"] == TARGET, "wrong finding target")
        severity = item["severity"]
        require(severity in ("critical", "high", "medium", "low"), "invalid review severity")
        fix = item["fix_commit"]
        if item["disposition"] == "closed":
            require(item["retest"] == "PASS" and isinstance(fix, str)
                    and re.fullmatch("[0-9a-f]{40}", fix), "unverified review fix")
            fixes.add(fix)
            closed += 1
        else:
            require(item["disposition"] == "accepted" and severity in ("medium", "low")
                    and fix is None and item["retest"] is None, "unresolved review finding")
    verify_fixes(source, commit, fixes)
    return dict(total=len(seen), closed=closed, accepted=len(seen) - closed)


def product_review(gate, record, commit, read):
    for field in PRODUCT_REFS[gate]:
        reference(record, field)
    if gate == "O31":
        require(record["target"] == TARGET and record["version"] == "rc-" + commit[:12]
                and type(record["page_bytes"]) is int and record["page_bytes"] == 4096
                and record["trusted_offline"] is True and record["non_root"] is True
                and record["bare_metal"] is True, "unsupported scope")
        dates = []
        for field in ("support_from", "support_until"):
            value = record[field]
            require(isinstance(value, str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value),
                    "invalid " + field)
            dates.append(date.fromisoformat(value))
        require(dates[0] <= dates[1] and dates[1] >= date.today(), "invalid support period")
        return {key: record[key] for key in ("target", "version", "support_from", "support_until")}
    pilot = customer_pilot(record["pilot_id"])
    require(all(read(name)["pilot_id"] == pilot for name in ("O36.json", "O37.json", "pilot.json")),
            "unconfirmed customer pilot")
    return {"pilot_matched": True}


def strict_json(raw):
    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), "duplicate JSON key")
        return obj
    value = json.loads(raw, object_pairs_hook=unique)
    encode(value)  # Also reject non-finite numbers.
    return value


def positive(x):
    return type(x) is int and x > 0


def scaling(pair, inventory, load, *, partial=False):
    expected = bind(inventory, pair["standard"], pair["exclusive"], partial)
    require(encode(pair) == encode(expected), "wrong concurrency package or stage")
    modes = {}
    for mode in ("standard", "exclusive"):
        raw = load(mode)
        meta = pair[mode]["logs"]["concurrency"]
        require(raw.endswith(b"\n") and encode(meta) == encode(dict(bytes=len(raw), sha256=sha(raw))),
                "changed concurrency log " + mode)
        rows = [strict_json(line) for line in raw.splitlines()]
        for row in rows:
            require(type(row["width"]) is int and row.get("workspace") == (None if mode == "standard" else mode),
                    "wrong concurrency width or mode")
            require(all(type(row.get(k)) in (int, float) for k in
                        ("elapsed", "ready_seconds", "writeback_seconds", "exit_seconds")), "missing batch timings")
        matrix(rows)
        require(len({r.get("sampler") for r in rows}) == 1, "inconsistent batch sampling")
        base = rows[0]["elapsed"]
        modes[mode] = [dict(width=r["width"], ready_seconds=r["ready_seconds"],
                            writeback_seconds=r["writeback_seconds"], exit_seconds=r["exit_seconds"],
                            elapsed_seconds=r["elapsed"], barrier_rss_bytes=r["rss_sum"],
                            jobs_per_second=r["width"] / r["elapsed"],
                            throughput_vs_one=r["width"] * base / r["elapsed"],
                            elapsed_vs_one=r["elapsed"] / base) for r in rows]
        for item, row in zip(modes[mode], rows):
            if "sampler" in row:
                item.update({k: row[k] for k in (*SAMPLING, "sampler")})
                item["sampler_fallbacks"] = row.get("sampler_fallbacks", 0)
    encode(modes)  # Derived rates must be finite before they enter the decision.
    return dict(schema=1, kind="knix-concurrency-fixture", source_status=pair["status"],
                zip_sha256=pair["zip_sha256"], fixture=pair["standard"]["inputs"]["concurrent.elf"],
                modes=modes)


def concurrency_report(read, path, inventory):
    return scaling(read("pair-final.json"), inventory,
                   lambda mode: path(mode + "/evidence/concurrency.jsonl").read_bytes())


def check_intervals(initial, history, final):
    require(type(history) is list and history, "missing intermediate checkpoints")
    previous = initial
    for current in [*history, final]:
        check_advance(previous, current)
        previous = current


def checkpoint_digests(initial, history):
    return [sha(encode(item)) for item in [initial, *history]]


def review_stability(read, blob, path, inventory, commit, *, approval=None):
    resident_proof(read("resident-proof.json"), read("slo-proof.json"))
    args = argparse.Namespace(archive=path("package.zip"), rebuild=path("rebuild.json"),
        inventory=path("dependencies.json"), target=TARGET, commit=commit, allow_development=False,
        standard=path("standard"), exclusive=path("exclusive"), progress=False,
        previous_pair=[],
        standard_anchor=path("standard-anchor.json"), exclusive_anchor=path("exclusive-anchor.json"))
    host = read("host.json")
    require(host["system"] == "Linux" and host["arch"] == "x86_64" and host["page_bytes"] == 4096
            and positive(host["uid"]) and host["dev"] is False and host["smoke"] is False,
            "unexpected stability host or run type")
    initial = bind(inventory, read("standard-anchor.json"), read("exclusive-anchor.json"), True)
    require(encode(initial) == blob("pair-initial.json"), "paired launch mismatch")
    history = read("pair-history.json")
    check_intervals(initial, history, read("pair-final.json"))
    digests = checkpoint_digests(initial, history)
    if approval is not None:
        require(approval.get("checkpoint_sha256") == digests, "O34 checkpoint history mismatch")
    rss = {}
    actual = paired(args, checkpoints=[initial, *history], rss=rss)
    require(encode(actual) == encode(read("pair-final.json")), "paired replay mismatch")
    return dict(intermediate_checkpoints=len(history), checkpoint_sha256=digests, resident_rss=rss)


def pilot_metrics(samples, count):
    require(set(samples) == {"native", "standard", "exclusive"}, "missing workload mode")
    measured = {}
    for mode, row in samples.items():
        ns = row["elapsed_ns"]
        require(isinstance(ns, list) and len(ns) == count and all(map(positive, ns)),
                "wrong latency sample count")
        require(all(positive(row[k]) for k in ("jobs", "wall_ns", "peak_rss_bytes", "recovery_ms")),
                "invalid workload metrics")
        ordered = sorted(ns)
        p99 = ordered[rank_index(len(ns), 99)]
        measured[mode] = dict(p50_ns=ordered[rank_index(len(ns), 50)],
                              p95_ns=ordered[rank_index(len(ns), 95)],
                              p99_ns=p99, jobs=row["jobs"], wall_ns=row["wall_ns"],
                              peak_rss_bytes=row["peak_rss_bytes"], recovery_ms=row["recovery_ms"])
    return measured


def performance(samples, limits):
    keys = ("samples", "max_p99_ns", "min_jobs_sec", "max_rss_bytes", "max_recovery_ms")
    require(isinstance(limits, dict) and set(limits) == set(keys)
            and all(positive(limits[k]) for k in keys if k != "min_jobs_sec"), "invalid SLO")
    rate = limits["min_jobs_sec"]
    if positive(rate):
        rate = dict(jobs=rate, seconds=1)
    require(isinstance(rate, dict) and set(rate) == {"jobs", "seconds"}
            and all(positive(x) for x in rate.values()), "invalid throughput SLO")
    measured = pilot_metrics(samples, limits["samples"])
    for mode, row in measured.items():
        if mode != "native":
            require(row["p99_ns"] <= limits["max_p99_ns"], mode + " P99")
            require(throughput_ok(row["jobs"] * rate["seconds"], row["wall_ns"], rate["jobs"]),
                    mode + " throughput")
            require(row["peak_rss_bytes"] <= limits["max_rss_bytes"], mode + " RSS")
            require(row["recovery_ms"] <= limits["max_recovery_ms"], mode + " recovery")
    return measured


TRIALS = {
    "O32": (("O32", "diagnostics", "diagnostics passed"),),
    "O33": (("O33", "operator_policy", "installed operator policy, audit and redaction passed"),),
    "O35": (("entry", "entry_matrix", ""),),
    "O36": (("integration", "integration", "Linux ELF runner integration passed"),
            ("mounts", "workspace_mounts", "Linux workspace selection passed")),
    "O38": (("delivery", "test_delivery", "signature, integrity, identity, expiry, withdrawal and replay passed"),),
    "O39": (("O39", "rollback", "rollback passed"), ("git", "git_recovery", "rollback passed"),
            ("exclusive", "workspace_recovery", "SQLite recovery passed"),
            *((f"sqlite-{journal}-{fault}", "sqlite_recovery", "recovery and reopen passed")
              for journal in ("delete", "wal") for fault in ("exit", "timeout"))),
}


def runtime(gate, read, blob, binding, *, previous_controller):
    runtime_logs(gate, read, blob, binding, previous_controller=previous_controller)
    if gate in ("O32", "O33"):
        duration = read("runtime.json")["logs"][gate]["elapsed_ns"]
        raw = blob(gate + ".log")
        if gate == "O33":
            require(raw.startswith(b"rc-" + binding["commit"][:12].encode() + b" "), "operator package version")
        return replay_operator(gate, raw, read("rebuild.json")["matches"], duration, strict_json)
    return {}


def runtime_logs(gate, read, blob, binding, *, previous_controller):
    trial = read("runtime.json")
    require(trial["schema"] == 1 and trial["binding"] == binding, "runtime inputs")
    for name, tool, marker in TRIALS[gate]:
        record = trial["logs"][name]
        data = blob(name + ".log")
        require(record["test"] == tool and type(record["exit"]) is int and record["exit"] == 0
                and positive(record["elapsed_ns"]) and sha(data) == record["sha256"]
                and marker in data.decode() and b"skipped" not in data.lower(), "runtime trial " + name)
    if gate == "O35":
        check_entry(read("entry.log"), read("rebuild.json"))
    if gate == "O36":
        files = read("rebuild.json")["matches"]
        limit = mount_matrix.capacity()
        require(mount_matrix.marker(limit) in blob("mounts.log").decode().splitlines(), "workspace launch count")
        rows = mount_matrix.expected_rows(limit)
        expected = dict(controller=files["knix"], fixture=files["example.elf"], rows=rows)
        require(encode(read("mounts.json")) == encode(expected), "workspace mount matrix")
    if gate == "O39":
        require(trial["previous_controller"] == previous_controller
                and re.fullmatch("[0-9a-f]{40}", trial["previous_commit"])
                and trial["previous_commit"] != binding["commit"], "rollback baseline")


def rollback_report(log, inventory, baseline):
    prefix = b"rollback evidence "
    receipts = [line[len(prefix):] for line in log.splitlines() if line.startswith(prefix)]
    require(len(receipts) == 1, "missing or duplicate rollback evidence")
    report = strict_json(receipts[0])
    binary = "knix.exe" if inventory["target"] == "windows-x64" else "knix"
    current = dict(controller=inventory["files"][binary]["sha256"], commit=inventory["commit"],
                   zip_sha256=inventory["zip_sha256"])
    previous = {k: baseline["previous_" + k] for k in current}
    for k, value in previous.items():
        require(re.fullmatch("[0-9a-f]{40}" if k == "commit" else "[0-9a-f]{64}", value)
                and value != current[k], "invalid rollback " + k)
    probes = [dict(active=which, controller=(previous if which == "old" else current)["controller"],
                   config=sha(b'{"input":"knix"}'), persist=sha(b"original"))
              for which in ("old", "old", "old", "new", "old")]
    elapsed = report["rollback_ns"]
    expected = dict(schema=1, target=inventory["target"], previous=previous, current=current,
                    switch_exits=[71, 72], probes=probes, rollback_ns=elapsed, quarantined=sha(b"changed"))
    require(positive(elapsed) and encode(report) == encode(expected), "rollback state mismatch")
    return dict(previous=previous, rollback_ns=elapsed)


def check_rollback(log, inventory, trial, approved):
    require(all(approved[k] == trial[k] for k in ("previous_commit", "previous_zip_sha256", "previous_controller")),
            "different approved rollback baseline")
    recorded = trial["logs"]["O39"]
    require(sha(log) == recorded["sha256"], "changed rollback log")
    result = rollback_report(log, inventory, approved)
    require(result["rollback_ns"] <= recorded["elapsed_ns"], "invalid rollback duration")
    return result


def recovery(read, old, current):
    require(re.fullmatch("[a-f0-9]{64}", old) and old != current, "invalid previous controller")
    git_recovery(TARGET, read("git.json"), old, current)
    pairs = dict(native=("native", "native"), guest=(current, current),
                 upgrade=(old, current), rollback=(current, old))
    hashes = {}
    for journal in ("delete", "wal"):
        for fault in ("exit", "timeout"):
            rows = read(f"sqlite-{journal}-{fault}.json")
            require(rows.keys() == pairs.keys(), "SQLite modes")
            for mode, (writer, reader) in pairs.items():
                digest = check_case(rows[mode], writer, reader, journal, fault)
                require(hashes.setdefault(journal, digest) == digest, "recovered data mismatch")
    check_exclusive(read("exclusive.json"), current, hashes)


def solver_result(text, ending):
    rows = properties(text, "x86_64")
    require(text.rstrip().endswith(ending), "unexpected solver outcome")
    if ending.startswith("**"):
        require(len(rows) == int(ending.split()[1]) and all(r.endswith(": SATISFIED") for r in rows),
                "incomplete solver coverage")
    else:
        failures = sum(row.endswith(": FAILURE") for row in rows)
        require((failures > 0) == (ending == "VERIFICATION FAILED")
                and all(row.endswith((": SUCCESS", ": FAILURE")) for row in rows)
                and re.findall(r"^\*\* (\d+) of (\d+) failed ", text, re.M) == [(str(failures), str(len(rows)))],
                "inconsistent solver property counts")
    return len(rows)


def solver_suite(logs):
    # Expected outcomes are owned by the checker, independent of the candidate.
    expected = {}
    def suite(directory, names, ending):
        for name in names.split():
            expected[directory + "/" + name + ".log"] = ending

    passed = "VERIFICATION SUCCESSFUL"
    failed = "VERIFICATION FAILED"
    legacy = archived_suite()
    controllers = "bounds credentials decimal rounding segments"
    contracts = "bounds credentials grants limits rounding segments streams"
    groups = {"formal": contracts, "formal/linux": controllers}
    coverage = dict(grants=3, decimal=3, limits=3, segments=3)
    if not legacy:
        groups["formal"] += " snapshot"
        groups["formal/windows"] = controllers
        coverage.update(grants=5, segments=4, snapshot=6)
        suite("formal", "negative_snap", failed)
    for directory, models in groups.items():
        suite(directory, models, passed)
        for name in models.split():
            n = coverage.get(name, 2)
            suite(directory, name + ".cover", f"** {n} of {n} covered (100.0%)")
    suite("formal", "negative", failed)
    for group in ("entry-proof/windows", "entry-proof/linux", "workspace-proof"):
        suite(group, "proof", passed)
        suite(group, "coverage", "** 4 of 4 covered (100.0%)")
        suite(group, "negative", failed)
    suite("workspace-proof", "scan", passed)
    suite("workspace-proof", "scan_cover", "** 5 of 5 covered (100.0%)")
    suite("workspace-proof", "wrong_exit wrong_root", failed)
    suite("delivery-proof", "proof publication", passed)
    suite("delivery-proof", "cover", "** 10 of 10 covered (100.0%)")
    suite("delivery-proof", "publication-cover", "** 8 of 8 covered (100.0%)")
    suite("delivery-proof", "negative lost-withdrawal publication-negative publication-sync-negative", failed)
    require(logs.keys() == expected.keys(), "incomplete release proof suite")
    counts = {name: solver_result(logs[name], ending) for name, ending in expected.items()}
    require(sum(v for k, v in counts.items() if not k.startswith("delivery-proof/")) == property_count()
            and sum(v for k, v in counts.items() if k.startswith("delivery-proof/")) == 75,
            "release property set changed")


def proofs(read, blob, binding, inventory, *, development=False):
    release = read("release-proofs.json")
    package = release["packages"][TARGET]
    bundle = release["proof_bundle"]
    tests = ROOT / "tests"
    auditors = ("proof_bundle.py", "proof_release.py")
    require(release["auditor_sha256"] == {n: sha((tests / n).read_bytes()) for n in auditors}
            and bundle["contracts_sha256"] == sha((tests / "contracts.k").read_bytes())
            and bundle["target"] == TARGET and package["files"] == read("rebuild.json")["matches"],
            "proof inputs differ from checkout or package")
    require(release["kind"] == "knix-release-proofs" and release["dirty"] is development
            and release["commit"] == binding["commit"] and package["binding"] == binding
            and sha(encode(bundle)) == release["proof_bundle_sha256"]
            and bundle["source_sha256"] == inventory["source_sha256"]
            and bundle["controller"] == inventory["files"]["knix"]["sha256"]
            and bundle["generated"]["linux"] == package["generated"], "release proof mismatch")
    for prefix, report, key in (("", release, "log_sha256"), ("file-", read("file-proof.json"), "logs")):
        logs = strict_json(gzip.decompress(blob(prefix + "solver-logs.json.gz")))
        require(logs and {k: sha(v.encode()) for k, v in logs.items()} == report[key], "solver logs")
        if not prefix:
            solver_suite(logs)
            extended_models(read, blob, release, logs, strict_json)
        else:
            harness = ("file_vectors.c", "table.c", "extract.py", "file_vectors.py")
            require(report["files"] == {n: sha((tests / "output_proof" / n).read_bytes()) for n in harness},
                    "file vector proof harness mismatch")
            require(report["generated"] == package["generated"] and report["properties"] == 42
                    and set(logs) == {"proof", "cover", "count", "length"}
                    and solver_result(logs["proof"], "VERIFICATION SUCCESSFUL") == 42
                    and solver_result(logs["cover"], "** 7 of 7 covered (100.0%)") == 7
                    and all("file table admission: FAILURE" in logs[n]
                            and solver_result(logs[n], "VERIFICATION FAILED") == 42 for n in ("count", "length")),
                    "file vector proof incomplete")


def signature(raw, root, trust, role):
    result = subprocess.run(["ssh-keygen", "-Y", "verify", "-n", "knix-ga", "-I", "knix-" + role,
                             "-f", trust / "allowed_signers", "-s", root / (role + ".sig")],
                            input=raw, capture_output=True, timeout=30)
    require(result.returncode == 0, "missing or invalid " + role + " signature")
    fingerprint = result.stdout.decode().split()[-1]
    require(fingerprint.startswith("SHA256:"), "missing signer fingerprint")
    return fingerprint


def ready(results):
    return results.keys() == GATES.keys() and all(r["status"] == "PASS" for r in results.values())


ERRORS = (KeyError, TypeError, IndexError, AttributeError, ValueError, OSError, EOFError,
          subprocess.SubprocessError, zipfile.BadZipFile, zlib.error, OverflowError)


def evaluate(raw, root, trust, expected_commit=None, source=ROOT):
    manifest = strict_json(raw)
    require(type(manifest["schema"]) is int and manifest["schema"] == 1 and manifest["target"] == TARGET, "unsupported manifest")
    commit = manifest["commit"]
    if expected_commit is not None:
        require(commit == expected_commit, "manifest and selected revision differ")
    files = manifest["files"]
    require(isinstance(files, dict), "missing file inventory")

    def path(name):
        p = root / name
        require(p.resolve().is_relative_to(root.resolve()), "evidence outside root")
        return p

    def blob(name):
        data = path(name).read_bytes()
        require(sha(data) == files[name], "digest mismatch " + name)
        return data

    def read(name):
        return strict_json(blob(name))

    binding, inventory = inspect_payload(blob("package.zip"), blob("rebuild.json"), TARGET, commit, False)
    require(encode(inventory) == blob("dependencies.json"), "inventory mismatch")
    controller = inventory["files"]["knix"]["sha256"]
    result = {}
    keys = {}
    for gate, (role, checks) in GATES.items():
        row = result[gate] = dict(owner=role, status="HOLD", evidence=gate + ".json")
        try:
            record = read(row["evidence"])
            require(record["binding"] == binding and record["gate"] == gate, "wrong approval scope")
            require(record["checks"] == {name: "PASS" for name in checks.split()}, "incomplete checklist")
            require(bool(blob(gate + ".log").strip()), "empty supporting record")
            if gate in TRIALS:
                row.update(runtime(gate, read, blob, binding, previous_controller=record.get("previous_controller")))
            if gate in PRODUCT_REFS:
                row.update(product_review(gate, record, commit, read))
            elif gate == "O34":
                if "checkpoint-proof.json" in files:
                    checkpoint_proof(read("checkpoint-proof.json"), read("slo-proof.json"))
                row["checkpoint_proof"] = "checkpoint-proof.json" in files
                row.update(review_stability(read, blob, path, inventory, commit, approval=record))
            elif gate == "O35":
                proofs(read, blob, binding, inventory)
                row["findings"] = independent_review(record, commit, source)
            elif gate == "O36":
                if "cancellation-proof.json" in files:
                    cancellation_proof(read("cancellation-proof.json"), read("slo-proof.json"))
                row["cancellation_proof"] = "cancellation-proof.json" in files
                vectors(read("package-vectors.json"), inventory, blob("host-vectors.elf"))
                row["applications"] = applications(read("applications.json"))
                customer_pilot(record["pilot_id"])
                validate_release(read("pilot.json"), inventory, record["pilot_id"], read("expectations.json"))
            elif gate == "O37":
                arithmetic_proof(read("slo-proof.json"))
                require(customer_pilot(record["pilot_id"]) == read("O36.json")["pilot_id"], "different pilot")
                pilot = read("pilot.json")
                measured = validate_release(pilot, inventory, record["pilot_id"], read("expectations.json"))
                row["sampling"] = timing_summary(pilot)
                require(encode(measured) == encode(read("measurements.json")), "pilot summary mismatch")
                require(encode(read("slo.json")) == encode(manifest["slo"]), "approved limits mismatch")
                row["metrics"] = performance(measured, manifest["slo"])
                if isinstance(manifest["slo"]["min_jobs_sec"], dict):
                    rate_proof(read("rate-proof.json"), read("slo-proof.json"))
                row["concurrency_fixture"] = concurrency_report(read, path, inventory)
            elif gate == "O38":
                row["source"] = source_identity(read("rebuild.json"), source)
                reproduction(read("reproduction.json"), binding, read("rebuild.json"))
                row["host"] = dependencies(read, inventory)
                blob("delivery.json")
                blob("delivery.json.sig")
                minimum = int((trust / "min-generation").read_text())
                require(verify(path("delivery.json"), trust / "delivery_signers", minimum, TARGET,
                               path("package.zip"), path("rebuild.json"), commit,
                               inventory_file=path("dependencies.json")) == binding, "delivery binding")
            elif gate == "O39":
                row["rollback"] = check_rollback(blob("O39.log"), inventory, read("runtime.json"), record)
                recovery(read, record["previous_controller"], controller)
            if role not in keys:
                keys[role] = signature(raw, root, trust, role)
            row.update(status="PASS", reason="verified", signer=keys[role])
        except ERRORS as exc:
            row["reason"] = str(exc) or type(exc).__name__
    if "review" in keys and list(keys.values()).count(keys["review"]) != 1:
        result["O35"].update(status="HOLD", reason="review signer is not independent")
    return dict(schema=1, binding=binding, manifest_sha256=sha(raw), gates=result,
                status="READY_FOR_APPROVAL" if ready(result) else "HOLD")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("manifest", "evidence", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--commit", help="expected commit of the checked-out candidate")
    parser.add_argument("--source", type=Path, default=ROOT, help="trusted Git checkout of the candidate")
    parser.add_argument("--trust", type=Path, default=Path("/etc/knix/ga"))
    args = parser.parse_args()
    try:
        report = evaluate(args.manifest.read_bytes(), args.evidence, args.trust, args.commit, args.source)
    except ERRORS as exc:
        report = dict(schema=1, status="HOLD", gates={g: dict(owner=r, status="HOLD",
                      evidence=g + ".json", reason=str(exc)) for g, (r, _) in GATES.items()})
    with args.out.open("xb") as output:
        output.write(encode(report))
    print(report["status"])
    return int(report["status"] != "READY_FOR_APPROVAL")


if __name__ == "__main__":
    sys.exit(main())
