"""Recompute the development measurements without granting GA or treating prefixes as complete."""
import gzip
import json
import re
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests/benchmark"))
from archive_inputs import archive_proofs
from audit_phases import phases
from audit_workspace import audit, package_header, repeat64
from ga_check import TRIALS, applications, encode, proofs, recovery, runtime, runtime_logs, sha, validate_pilot
from package_vectors import check_record
from stability import summarize, endurance
from stability_pair import bind

DATA = ROOT / "docs/evidence/ga-dev"
RUN = DATA / "ga-check"
X = RUN / "linux-x64"
S = RUN / "stability"


def read(path):
    return json.loads(path.read_bytes())


def rows(path):
    return list(map(json.loads, path.read_bytes().splitlines()))


class Evidence(unittest.TestCase):
    def test_cancellation_proof(self):
        from ga_cancellation_proof import SOURCE, extract, validate
        proof = read(RUN / "cancellation-proof.json")
        slo = read(RUN / "clean-1213/arithmetic/slo-proof.json")
        validate(proof, slo)
        self.assertEqual(sorted(row["response"] for row in proof["cases"].values()),
                         ["sat"] * 4 + ["unsat"] * 5)
        for key in ("source_sha256", "checker_sha256", "solver_sha256"):
            with self.assertRaisesRegex(ValueError, "cancellation proof mismatch"):
                validate(dict(proof, **{key: "0" * 64}), slo)
        for key, row in proof["cases"].items():
            changed = dict(row, response="sat" if row["response"] == "unsat" else "unsat")
            with self.assertRaisesRegex(ValueError, "cancellation proof mismatch"):
                validate(dict(proof, cases={**proof["cases"], key: changed}), slo)
        raw = SOURCE.read_bytes()
        self.assertEqual(extract(raw)["gst_margin"], 50)
        for before, after in (
                (b'hash_value(row["marker_sha256"]) and ', b""),
                (b"and sent is None ", b""),
                (b'and row["stderr"] == sha256(TIMEOUT_ERROR).hexdigest()', b"")):
            with self.assertRaisesRegex(ValueError, "unsupported cancellation"):
                extract(raw.replace(before, after))

    def test_checkpoint_proof(self):
        from ga_checkpoint_proof import SOURCE, operators, validate
        proof = read(RUN / "checkpoint-proof.json")
        slo = read(RUN / "clean-1213/arithmetic/slo-proof.json")
        validate(proof, slo)
        self.assertEqual(sorted(row["response"] for row in proof["cases"].values()),
                         ["sat"] * 3 + ["unsat"] * 4)
        for key in ("source_sha256", "checker_sha256", "solver_sha256"):
            with self.assertRaisesRegex(ValueError, "checkpoint proof mismatch"):
                validate(dict(proof, **{key: "0"*64}), slo)
        for key, row in proof["cases"].items():
            changed = dict(row, response="sat" if row["response"] == "unsat" else "unsat")
            with self.assertRaisesRegex(ValueError, "checkpoint proof mismatch"):
                validate(dict(proof, cases={**proof["cases"], key: changed}), slo)
        raw = SOURCE.read_bytes()
        self.assertEqual(operators(raw), ("<=", ">"))
        for before, after in ((b'("standard", "exclusive")', b'("standard",)'),
                              (b'"resident", "endurance"', b'"resident", "resident"'),
                              (b"progressed |=", b"progressed =")):
            with self.assertRaisesRegex(ValueError, "unsupported checkpoint"):
                operators(raw.replace(before, after))

    def test_pilot_output_comparison(self):
        from hashlib import sha256
        folder = RUN / "clean-1213/linux-arm64"
        package = read(folder / "dependencies.json")["zip_sha256"]
        before, after = [read(folder / "pilot-output" / name) for name in ("before.json", "after.json")]
        self.assertNotEqual(before["pilot_sha256"], after["pilot_sha256"])
        for key in ("platform", "python", "psutil"):
            self.assertEqual(before[key], after[key])
        for record in (before, after):
            self.assertEqual(record["scope"], "COLLECTOR_ONLY")
            self.assertEqual(record["package_sha256"], package)
            self.assertEqual(len(record["native_cold_rss_samples"]), 20)
            self.assertEqual([r["mode"] for r in record["rows"]], ["native", "standard", "exclusive", "native"])
        self.assertEqual(before["native_cold_rss_samples"], [0] * 20)
        self.assertTrue(all(n > 0 for n in after["native_cold_rss_samples"]))
        for old, new, mib in zip(before["rows"], after["rows"], (3, 3, 3, 64)):
            expected = sha256()
            block = bytes(range(256)) * 4096
            for _ in range(mib):
                expected.update(block)
            expected.update(bytes(range(17)))
            for row in (old, new):
                self.assertEqual(row["stdout_bytes"], mib * 2**20 + 17)
                self.assertEqual(row["stdout_sha256"], expected.hexdigest())
            self.assertLess(0, new["collector_peak_traced_bytes"])
            self.assertLess(new["collector_peak_traced_bytes"], old["collector_peak_traced_bytes"])

    def test_rebuilds(self):
        base = read(X / "rebuild.json")
        for target in ("linux-x64", "linux-arm64", "emulated", "macos-arm64", "windows-x64"):
            directory = RUN / target
            run = read(directory / "rebuild.json")
            inv = read(directory / "dependencies.json")
            self.assertIs(run["dirty"], True)
            self.assertEqual(run["sources"], base["sources"])
            self.assertEqual(sha(encode(run["sources"])), run["source_sha256"])
            self.assertEqual(inv["rebuild_sha256"], sha(encode(run)))
            for name in ("source_sha256", "commit", "target", "zip_sha256"):
                self.assertEqual(inv[name], run[name])
            for name in ("knix", "knix-bootstrap", "knix.exe", "knixctl.py"):
                if name in run["matches"]:
                    self.assertEqual(run["matches"][name], inv["files"][name]["sha256"])
            if run["target"].startswith("linux"):
                record = read(directory / ("vectors.json" if target == "emulated" else "package-vectors.json"))
                check_record(record, inv, read(RUN / "fixtures.json")[target]["host-vectors.elf"])
        emulated = read(RUN / "emulated/rebuild.json")
        self.assertNotEqual(base["tools"]["cc"], emulated["tools"]["cc"])
        self.assertNotEqual(base["matches"]["knix"], emulated["matches"]["knix"])

    def test_package_reproduction(self):
        from ga_reproduce import validate, DEBS
        for path in (X, RUN / "emulated"):
            original = read(path / "rebuild.json")
            inventory = read(path / "dependencies.json")
            binding = dict(commit=original["commit"], zip_sha256=original["zip_sha256"],
                           rebuild_sha256=sha(encode(original)), dependencies_sha256=sha(encode(inventory)))
            record = read(path / "reproduction.json")
            validate(record, binding, original)
            self.assertEqual(record.get("compiler_archives"), None if path == X else DEBS)
            for field in ("repacked_sha256", "rebuilt_sha256", "source_sha256", "sbom_sha256"):
                with self.assertRaises(ValueError):
                    validate(dict(record, **{field: "0" * 64}), binding, original)
            with self.assertRaises(ValueError):
                validate(dict(record, dirty=False), binding, original)
            with self.assertRaises(ValueError):
                validate(dict(record, compiler_archives={"gcc": "not verified"}), binding, original)
        with self.assertRaises(ValueError):
            validate(read(X / "reproduction.json"), binding, original)

    def test_host_dependency_closure(self):
        from ga_dependencies import validate
        inv = read(X / "dependencies.json")
        def report(name):
            return read(X / name)
        self.assertEqual(validate(report, inv), dict(modules=98, libraries=8, packages=9))
        for field in ("notice_sha256", "version"):
            host = report("linux-host.json")
            host["package"][field] = "changed"
            with self.assertRaises(ValueError):
                validate(lambda n: host if n == "linux-host.json" else report(n), inv)
        elf = report("operator-elf.json")
        elf["libraries"]["libc.so.6"]["sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            validate(lambda n: elf if n == "operator-elf.json" else report(n), inv)
        with self.assertRaises(ValueError):
            validate(report, read(RUN / "emulated/dependencies.json"))

    def test_ubuntu_architectures(self):
        from ga_dependencies import validate_sources
        base = RUN / "rehearsal"
        texts = []
        for arch, other in (("linux-x64", "linux-arm64"), ("linux-arm64", "linux-x64")):
            def load(name):
                return read(base / arch / name)
            inv = load("dependencies.json")
            self.assertEqual(validate_sources(load, inv), dict(sources=48, notices=7))
            texts.append(load("operator-sources.json")["notices"])
            for report in ("operator-ubuntu.json", "operator-elf.json", "operator-sources.json"):
                with self.assertRaises(ValueError, msg=report):
                    validate_sources(lambda n: read(base / other / n) if n == report else load(n), inv)
        self.assertEqual(*texts)

    def test_ubuntu_sources(self):
        from ga_dependencies import validate_complete
        directory = RUN / "rehearsal/linux-x64"
        sources = read(directory / "operator-sources.json")
        inventory = read(directory / "dependencies.json")
        def load(name):
            return sources if name == "operator-sources.json" else read(directory / name)
        self.assertEqual(validate_complete(load, inventory),
                         dict(modules=98, libraries=8, packages=9, sources=48, notices=7))
        for edit in ("path", "package", "sha256", "missing", "altered", "omitted", "mixed"):
            sources = read(directory / "operator-sources.json")
            if edit == "mixed":
                sources["native_sha256"] = sha((X / "operator-elf.json").read_bytes())
            elif edit == "missing":
                del sources["files"]["json"]
            elif edit == "altered":
                key = next(iter(sources["notices"]))
                sources["notices"][key] += "changed"
            elif edit == "omitted":
                sources["notices"].popitem()
            else:
                sources["files"]["json"][edit] = "libc6:amd64" if edit == "package" else "changed"
            with self.assertRaises(ValueError, msg=edit):
                validate_complete(load, inventory)

    def test_development_hold(self):
        inv = read(X / "dependencies.json")
        attempt = read(X / "development-input.json")
        self.assertEqual(attempt["commit"], inv["commit"])
        self.assertEqual(attempt["files"], {"package.zip": inv["zip_sha256"],
            "dependencies.json": sha(encode(inv)), "rebuild.json": inv["rebuild_sha256"]})
        decision = read(X / "development-decision.json")
        self.assertEqual(decision["status"], "HOLD")
        self.assertEqual(set(decision["gates"]), {f"O{i}" for i in range(31, 41)})
        for row in decision["gates"].values():
            self.assertEqual((row["status"], row["reason"]), ("HOLD", "unapproved development build"))

    def test_archive_does_not_identify_the_current_checkout(self):
        # The same archived record must still fail the production input check.
        def blob(name):
            return (X / name).read_bytes()
        with self.assertRaisesRegex(ValueError, "proof inputs differ"):
            proofs(lambda name: json.loads(blob(name)), blob, {}, {}, development=True)

    @archive_proofs()
    def test_proof_archive(self):
        def blob(name):
            if "/" in name:
                return (RUN / "extended" / name).read_bytes()
            return (X / {"file-proof.json": "report.json", "file-solver-logs.json.gz": "logs.json.gz"}.get(name, name)).read_bytes()
        inv = read(X / "dependencies.json")
        binding = {k: inv[k] for k in ("commit", "zip_sha256", "rebuild_sha256")}
        binding["dependencies_sha256"] = sha(encode(inv))
        proofs(lambda name: json.loads(blob(name)), blob, binding, inv, development=True)
        with self.assertRaises(ValueError):
            proofs(lambda name: json.loads(blob(name)), blob, binding, inv)
        report = read(X / "release-proofs.json")
        self.assertEqual(report["packages"]["windows-x64"]["binding"]["zip_sha256"],
                         read(RUN / "windows-x64/dependencies.json")["zip_sha256"])

    @archive_proofs()
    def test_changed_solver_verdict(self):
        from ga_models import validate
        base = read(X / "release-proofs.json")
        baseline = json.loads(gzip.decompress((X / "solver-logs.json.gz").read_bytes()))
        report = read(RUN / "extended/output/vector/report.json")
        logs = json.loads(gzip.decompress((RUN / "extended/output/vector/logs.json.gz").read_bytes()))
        key = "linux-x64/proof"
        logs[key] = logs[key].replace("VERIFICATION SUCCESSFUL", "VERIFICATION FAILED")
        report["logs"][key] = sha(logs[key].encode())
        changes = {"output/vector/report.json": encode(report),
                   "output/vector/logs.json.gz": gzip.compress(encode(logs))}
        def blob(name):
            if name in changes:
                return changes[name]
            return ((RUN / "extended" if "/" in name else X) / name).read_bytes()
        with self.assertRaisesRegex(ValueError, "different CBMC verdicts"):
            validate(lambda n: json.loads(blob(n)), blob, base, baseline, json.loads)

    @archive_proofs()
    def test_second_solver_environment(self):
        from compare_solver_logs import compare, properties, read as solver_logs
        from ga_check import solver_suite
        directory = RUN / "emulated"
        base = directory / "release-proofs.json"
        replay = directory / "linux-arm64/report.json"
        report = read(base)
        self.assertEqual(read(replay)["baseline_sha256"], sha(base.read_bytes()))
        self.assertEqual(report["proof_bundle"]["generated"], read(X / base.name)["proof_bundle"]["generated"])
        for package, path in ((report["packages"]["linux-x64"], directory),
                              (report["packages"]["windows-x64"], RUN / "windows-x64"),
                              (read(replay), RUN / "linux-arm64")):
            inv = read(path / "dependencies.json")
            binding = {k: inv[k] for k in ("commit", "zip_sha256", "rebuild_sha256")}
            self.assertEqual(package["binding"], dict(binding, dependencies_sha256=sha(encode(inv))))
            self.assertEqual(package["files"], read(path / "rebuild.json")["matches"])
        observed, reference = solver_logs(base), solver_logs(X / base.name)
        solver_suite(observed)
        self.assertEqual(compare(observed, solver_logs(replay)), 924)
        self.assertEqual(observed.keys(), reference.keys())

        def results(text):
            # Coverage includes the absolute path of the checkout.
            return [re.sub(r"\] file /.*?/tests/delivery_proof/", "] file tests/delivery_proof/", row)
                    for row in properties(text, "x86_64")]
        for name in reference:
            self.assertEqual(results(observed[name]), results(reference[name]), name)

    def test_arm_model(self):
        from compare_solver_logs import compare, read as solver_logs
        base = X / "release-proofs.json"
        arm = RUN / "extended/linux-arm64/report.json"
        proof = read(arm)
        bundle = read(base)["proof_bundle"]
        inv = read(RUN / "linux-arm64/dependencies.json")
        binding = {k: inv[k] for k in ("commit", "zip_sha256", "rebuild_sha256")}
        self.assertEqual(proof["binding"], dict(binding, dependencies_sha256=sha(encode(inv))))
        self.assertEqual(proof["files"], read(RUN / "linux-arm64/rebuild.json")["matches"])
        self.assertEqual(proof["baseline_sha256"], sha(base.read_bytes()))
        self.assertEqual(proof["controller_c"], bundle["generated"]["linux"])
        self.assertEqual(proof["reports"], bundle["reports"])
        self.assertEqual(compare(solver_logs(base), solver_logs(arm)), 924)

    def test_extended_models(self):
        from compare_solver_logs import properties
        extended = RUN / "extended"
        base = X / "release-proofs.json"
        generated = read(base)["proof_bundle"]["generated"]

        def logs(folder):
            result = json.loads(gzip.decompress((folder / "logs.json.gz").read_bytes()))
            self.assertEqual({k: sha(v.encode()) for k, v in result.items()}, read(folder / "report.json")["logs"])
            return result

        for suite in ("decimal", "grants", "output", "output/vector", "output/table"):
            with self.subTest(suite=suite):
                original = DATA / "writev" / suite
                current = extended / suite
                prior = read(original / "report.json")
                report = read(current / "report.json")
                self.assertEqual(report["files"], prior["files"])
                if suite == "grants":
                    self.assertEqual(report["decimal_sha256"], sha((extended / "decimal/report.json").read_bytes()))
                else:
                    key = "baseline_sha256" if suite == "decimal" else "release_sha256"
                    self.assertEqual(report[key], sha(base.read_bytes()))
                    self.assertEqual(report["arm_sha256"], sha((extended / "linux-arm64/report.json").read_bytes()))
                if suite == "decimal":
                    for key in ("results", "model_sha256"):
                        self.assertEqual(report[key], prior[key])
                else:
                    for name, target in prior["targets"].items():
                        target["generated"] = generated[name.split("-")[0]]
                        if name.startswith("linux-") and suite in ("output/vector", "output/table"):
                            # Generated diagnostic locations moved up five lines. Reconstruct
                            # the exact earlier header digest before accepting the new bytes.
                            model = (current / "linux-model.h.txt").read_text()
                            previous = re.sub(r"k_file59, (29\d\d)\)",
                                lambda m: f"k_file59, {int(m[1])+5})", model)
                            self.assertEqual(sha(previous.encode()), target["model"])
                            target["model"] = sha(model.encode())
                    self.assertEqual(report["targets"], prior["targets"])
                actual, expected = logs(current), logs(original)
                self.assertEqual(actual.keys(), expected.keys())
                for name, text in actual.items():
                    arch = "arm64" if "arm64" in name else "x86_64"
                    self.assertEqual(properties(text, arch), properties(expected[name], arch))

    def test_windows_exit_blocker(self):
        directory = RUN / "windows-x64"
        controller = read(directory / "rebuild.json")["matches"]["knix.exe"]
        fixture = read(RUN / "fixtures.json")["windows-x64"]["concurrent.elf"]
        direct = phases(rows(directory / "direct3.jsonl"), controller, fixture)
        nested = phases(rows(directory / "nested3.jsonl"), controller, fixture)
        self.assertEqual(direct["status"], "FAIL")
        self.assertEqual(direct["batches"][-1]["width"], 32)
        self.assertGreater(direct["batches"][-1]["late"], 0)
        self.assertEqual(nested["status"], "PASS")

    def test_windows_complete_matrix(self):
        self.check_windows_matrix(RUN / "windows-x64", [0, 0, 48, 45])
        self.check_windows_matrix(RUN / "clean-1213/windows-x64", [0, 0, 38, 40])

    def check_windows_matrix(self, directory, expected):
        from windows_matrix import compare
        fixture = read(RUN / "fixtures.json")["windows-x64"]["concurrent.elf"]
        summary = compare(directory, fixture)
        self.assertEqual(summary, read(directory / "matrix.json"))
        self.assertEqual(summary["status"], "FAIL")
        for name, late in (("direct", expected), ("nested", [0, 0, 0, 0])):
            widths = summary["runs"][name]["widths"]
            self.assertEqual([widths[w]["late_exits"] for w in ("1", "8", "32", "64")], late)
            self.assertEqual(sum(row["late_relays"] for row in widths.values()), 0)
            self.assertEqual(sum(row["jobs"] for row in widths.values()), 315)

    def test_pilot_clocks(self):
        from ga_pilot import timing_summary
        linux = RUN / "rehearsal/linux-x64"
        inventory = read(linux / "dependencies.json")
        expected = read(linux / "pilot/inline/expectations.json")
        for name, clock in (("inline", "inline"), ("independent", "pidfd")):
            directory = linux / "pilot" / name
            self.assertEqual(read(directory / "expectations.json"), expected)
            report = read(directory / "pilot.json")
            result = validate_pilot(report, inventory, "engineering-sqlite-demo", expected)
            self.assertEqual(result, read(directory / "measurements.json"))
            self.assertTrue(all(row["jobs"] == 101 for row in result.values()))
            self.assertEqual(timing_summary(report)["timing"], clock)
        for key, bad in (("timing", "waitid"), ("rss_samples", 0), ("sampler_fallbacks", -1)):
            report = read(linux / "pilot/independent/pilot.json")
            report["records"]["exclusive"][-1]["interruption"][key] = bad
            with self.assertRaisesRegex(ValueError, "inconsistent pilot sampling"):
                validate_pilot(report, inventory, "engineering-sqlite-demo", expected)

    def test_clean_pilot_review(self):
        import shutil
        import tempfile
        from ga_check import customer_pilot
        from ga_pilot_review import replay
        root = RUN / "clean-1213"
        directory = root / "pilot"
        inv = read(root / "dependencies.json")
        reference = read(RUN / "rehearsal/linux-x64/pilot/continuity/expectations.json")
        result = replay(directory, inv, reference)
        self.assertEqual(dict(result, binding=read(root / "preflight.json")["binding"]),
                         read(directory / "replay.json"))
        self.assertEqual(result["status"], "MEASURED_ONLY")
        self.assertIsNone(result["slo_sha256"])
        with self.assertRaisesRegex(ValueError, "unconfirmed customer"):
            customer_pilot(result["pilot_id"])
        with self.assertRaisesRegex(ValueError, "different reference"):
            replay(directory, inv, dict(reference, dataset="0"*64))
        with self.assertRaisesRegex(ValueError, "wrong pilot package"):
            replay(directory, dict(inv, zip_sha256="0"*64), reference)
        # Exercise exact measurement boundaries only. These are not approved SLOs.
        limits = dict(samples=101, max_p99_ns=121921156, max_rss_bytes=34926592, max_recovery_ms=119,
                      min_jobs_sec=dict(jobs=101000000000, seconds=11309976334))
        checked = replay(directory, inv, reference, limits)
        self.assertEqual(checked["status"], "LIMITS_MET")
        self.assertEqual(checked["metrics"], result["metrics"])
        self.assertEqual(checked["slo_sha256"], sha(encode(limits)))
        for key, value, message in (
                ("samples", 100, "sample count"), ("max_p99_ns", 121921155, "P99"),
                ("max_rss_bytes", 34926591, "RSS"), ("max_recovery_ms", 118, "recovery"),
                ("min_jobs_sec", dict(jobs=101000000001, seconds=11309976334), "throughput")):
            with self.assertRaisesRegex(ValueError, message):
                replay(directory, inv, reference, dict(limits, **{key: value}))
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp) / "pilot"
            shutil.copytree(directory, copy)
            (copy / "measurements.json").write_bytes(b"{}")
            with self.assertRaisesRegex(ValueError, "pilot summary mismatch"):
                replay(copy, inv, reference)

    def test_linux_timing(self):
        from linux_timing import audit
        root = RUN / "clean-1213"
        folder = root / "linux-timing"
        rows = list(map(json.loads, gzip.decompress((folder / "events.jsonl.gz").read_bytes()).splitlines()))
        proof = read(root / "verified/release-proofs.json")["packages"]["linux-x64"]
        args = (read(root / "dependencies.json"), read(root / "pilot/expectations.json"), proof["binding"])
        self.assertEqual(rows[0]["build"]["source"], proof["generated"])
        self.assertEqual(rows[0]["build"]["generated"],
                         "c9e7f60f4c0621afdd235239b45ad1a6b06e225f44eb0457bf9d5dc98244bb3c")
        self.assertEqual(audit(rows, *args), read(folder / "summary.json"))
        with self.assertRaisesRegex(ValueError, "incomplete"):
            audit(rows[:-1], *args)
        timed = rows[2]
        self.assertEqual(timed["binary"], "timed")
        for change in (dict(offset_ns=timed["offset_ns"][::-1]), dict(elapsed_ns=1),
                       dict(case="ledger"), dict(exit=0), dict(workspace="0"*64)):
            with self.assertRaises(ValueError):
                audit([*rows[:2], dict(timed, **change), *rows[3:]], *args)

    def test_detailed_linux_timing(self):
        from linux_timing import audit
        root = RUN / "clean-1213"
        folder = root / "linux-arm64/timing"
        rows = list(map(json.loads, gzip.decompress((folder / "events.jsonl.gz").read_bytes()).splitlines()))
        proof = read(root / "verified/linux-arm64/report.json")
        args = (read(folder.parent / "dependencies.json"), read(folder / "expected.json"), proof["binding"])
        self.assertEqual(rows[0]["build"]["source"], proof["controller_c"])
        self.assertEqual(rows[0]["build"]["generated"],
                         "0e6b74a0b746afebc356363227ebddb9d26a44be94c3091511027bd2095d5851")
        self.assertEqual(audit(rows, *args), read(folder / "summary.json"))
        fields = rows[0]["build"]["marks"]
        for row in rows[1:]:
            if row["binary"] == "timed":
                points = dict(zip(fields, row["offset_ns"]))
                self.assertLess(points["fork"], points["wait_child"])
                self.assertLess(points["wait_child"], points["ready"])
                self.assertLess(row["next_ns"], points["cleanup"] - points["dispatch"])
        for change in (dict(events=True), dict(events=0), dict(next_ns=-1),
                       dict(next_ns=rows[2]["elapsed_ns"]), dict(offset_ns=rows[2]["offset_ns"][:-1])):
            with self.assertRaises(ValueError):
                audit([*rows[:2], dict(rows[2], **change), *rows[3:]], *args)

    def test_ledger_startup(self):
        from ga_pilot_review import replay
        from ledger_startup import audit
        root = RUN / "clean-1213"
        inventory = read(root / "dependencies.json")
        default = read(root / "pilot/expectations.json")
        alternate = root / "pilot-no-site"
        expected = read(alternate / "expectations.json")
        self.assertNotEqual(default["spec_sha256"], expected["spec_sha256"])
        self.assertEqual(dict(default, spec_sha256=expected["spec_sha256"]), expected)
        result = replay(alternate, inventory, expected)
        self.assertEqual(dict(result, binding=read(root / "bindings.json")["linux-x64"]),
                         read(alternate / "replay.json"))
        self.assertEqual(result["status"], "MEASURED_ONLY")
        self.assertTrue(all(row["jobs"] == 101 for row in result["metrics"].values()))
        data = gzip.decompress((root / "startup/events.jsonl.gz").read_bytes())
        events = list(map(json.loads, data.splitlines()))
        self.assertEqual(len(events), 1819)
        self.assertEqual(audit(events, inventory, default), read(root / "startup/summary.json"))
        with self.assertRaisesRegex(ValueError, "incomplete"):
            audit(events[:-1], inventory, default)
        with self.assertRaisesRegex(ValueError, "different demo"):
            audit(events, inventory, expected)
        for change in (dict(argv=events[2]["argv"]), dict(round=1), dict(elapsed_ns=0),
                       dict(workspace="0"*64), dict(stdout="0"*64), dict(timing="inline")):
            with self.assertRaises(ValueError, msg=change):
                audit([events[0], dict(events[1], **change), *events[2:]], inventory, default)

    def test_pilot_continuity(self):
        from ga_pilot import validate_release
        linux = RUN / "rehearsal/linux-x64"
        pilot = linux / "pilot"
        directory = pilot / "continuity"
        inventory = read(linux / "dependencies.json")
        expected = read(directory / "expectations.json")
        self.assertEqual(expected, read(pilot / "independent/expectations.json"))
        def replay(report):
            return validate_release(report, inventory, "engineering-sqlite-demo", expected)
        result = replay(read(directory / "pilot.json"))
        self.assertEqual(result, read(directory / "measurements.json"))
        self.assertTrue(all(row["jobs"] == 101 for row in result.values()))
        for legacy in ("inline", "independent"):
            with self.assertRaisesRegex(ValueError, "pilot must record"):
                replay(read(pilot / legacy / "pilot.json"))
        for mode in result:
            for phase, key, invalid in (
                    ("run", "input_workspace", "0"*64), ("run", "stderr", "0"*64),
                    ("interrupt", "input_workspace", "0"*64), ("interrupt", "marker_sha256", ""),
                    ("interrupt", "kill_sent_ns", 1), ("recover", "input_workspace", expected["dataset"]),
                    ("recover", "stderr", "0"*64)):
                report = read(directory / "pilot.json")
                rows = report["records"][mode]
                selected = dict(run=rows[0], interrupt=rows[-1]["interruption"], recover=rows[-1])
                selected[phase][key] = invalid
                with self.assertRaises(ValueError, msg=(mode, phase, key)):
                    replay(report)
            if mode != "native":
                report = read(directory / "pilot.json")
                report["records"][mode][-1]["interruption"]["stderr"] = sha(b"")
                with self.assertRaisesRegex(ValueError, "guest cancellation"):
                    replay(report)

    def test_sampling_comparison(self):
        from launch_sampling import audit as sampler_audit
        linux = RUN / "rehearsal/linux-x64"
        items = rows(linux / "sampling.jsonl")
        inv = read(linux / "dependencies.json")
        fixture = read(RUN / "fixtures.json")["linux-x64"]["concurrent.elf"]
        self.assertEqual(sampler_audit(items, inv, fixture), read(linux / "sampling.json"))
        with self.assertRaises(ValueError):
            sampler_audit(items[:-1], inv, fixture)
        for change in (dict(sampling_seconds=100), dict(sampler="local"), dict(sampler_fallbacks=1),
                       dict(workspace="standard"), dict(status="FAIL")):
            with self.assertRaises(ValueError):
                sampler_audit([items[0], dict(items[1], **change), *items[2:]], inv, fixture)

    def test_scaling(self):
        from ga_check import scaling
        from ga_scaling import archived
        inventory = read(X / "dependencies.json")
        report = archived(S, inventory)
        self.assertEqual(report, read(S / "scaling.json"))
        self.assertEqual(report["source_status"], "PREFIX_ONLY")
        pair = read(S / "pair.json")
        def log(mode):
            raw = json.loads(gzip.decompress((S / (mode + ".json.gz")).read_bytes()))
            return raw["concurrency.jsonl"].encode()
        with self.assertRaises(ValueError):
            scaling(pair, inventory, log)
        with self.assertRaisesRegex(ValueError, "changed concurrency"):
            scaling(pair, inventory, lambda mode: log("standard"), partial=True)
        for mode, rows in report["modes"].items():
            self.assertEqual([r["width"] for r in rows], [1, 8, 32, 64])
            for row in rows:
                self.assertAlmostEqual(row["jobs_per_second"] * row["elapsed_seconds"], row["width"])
                self.assertAlmostEqual(row["throughput_vs_one"] * row["elapsed_vs_one"], row["width"])

    def test_checkpoint_intervals(self):
        from ga_check import check_intervals
        initial = read(S / "pair-initial.json")
        history = [read(S / f"pair-{name}.json") for name in ("1", "2", "3", "4", "hour1", "3000", "hour2", "3994", "5004", "6022", "6209")]
        latest = read(S / "pair.json")
        check_intervals(initial, history, latest)
        for invalid in ([], history[::-1], [history[0]] * 2, [initial], [latest]):
            with self.assertRaises(ValueError):
                check_intervals(initial, invalid, latest)

    def test_retained_history_for_review(self):
        from ga_archive import prior_history
        inventory = read(X / "dependencies.json")
        initial = read(S / "pair-initial.json")
        names = ("next", "checkpoint", "reviewed", "1", "2", "3", "4", "hour1",
                 "3000", "hour2", "3994", "5004", "6022")
        history = [read(S / f"pair-{n}.json") for n in names]
        retained = S / "offline-6022.json"
        actual = prior_history(retained, inventory, initial, history)
        self.assertEqual(actual, read(S / "offline-6209.json")["checkpoint_sha256"][:-1])
        for i in range(len(history)):
            with self.assertRaisesRegex(ValueError, "history differs"):
                prior_history(retained, inventory, initial, history[:i] + history[i+1:])
        extended = [*history, read(S / "pair-6209.json")]
        actual_latest = prior_history(S / "offline-6209.json", inventory, initial, extended)
        self.assertEqual(actual_latest, read(S / "offline-10000.json")["checkpoint_sha256"][:-1])
        for i in range(len(extended)):
            with self.assertRaisesRegex(ValueError, "history differs"):
                prior_history(S / "offline-6209.json", inventory, initial, extended[:i] + extended[i+1:])

    def test_offline_history(self):
        from ga_archive import check_prior
        prior = read(S / "offline-6022.json")
        inventory = read(X / "dependencies.json")
        current = read(S / "offline-6209.json")
        inputs = current["inputs"]
        first, *rest = current["checkpoint_sha256"][:-1]
        self.assertEqual(len(rest), 13)
        accepted = []
        for mask in range(1 << len(rest)):
            history = [first] + [value for i, value in enumerate(rest) if mask & (1 << i)]
            try:
                check_prior(prior, inventory, inputs, history)
            except ValueError:
                continue
            accepted.append(mask)
        self.assertEqual(accepted, [(1 << len(rest)) - 1])
        history = [first, *rest]
        for invalid in (history[::-1], history + rest[-1:], history[1:]):
            with self.assertRaisesRegex(ValueError, "history differs"):
                check_prior(prior, inventory, inputs, invalid)
        for field, value in (("source_status", "PASS"), ("schema", True), ("status", "PASS"),
                             ("target", "linux-arm64"), ("commit", "0"*40), ("zip_sha256", "0"*64),
                             ("inputs", {})):
            with self.assertRaises(ValueError):
                check_prior(dict(prior, **{field: value}), inventory, inputs, history)

    def test_offline_checkpoint(self):
        from ga_archive import replay
        import shutil
        import tempfile
        inventory = read(X / "dependencies.json")
        initial = read(S / "pair-initial.json")
        names = ("next", "checkpoint", "reviewed", "1", "2", "3", "4", "hour1",
                 "3000", "hour2", "3994", "5004", "6022", "6209")
        history = [read(S / f"pair-{n}.json") for n in names]
        inputs = initial["standard"]["inputs"]
        prior = read(S / "offline-6209.json")
        with self.assertRaisesRegex(ValueError, "history differs"):
            replay(S, inventory, inputs, initial, history[1:], prior)
        result = replay(S, inventory, inputs, initial, history, prior)
        self.assertEqual(result, read(S / "offline-10000.json"))
        self.assertEqual((result["status"], result["source_status"]), ("OFFLINE_REPLAY", "PREFIX_ONLY"))
        self.assertEqual((result["modes"]["standard"]["rounds"], result["modes"]["exclusive"]["rounds"]), (10000, 10000))
        self.assertNotIn("active", result)
        with self.assertRaisesRegex(ValueError, "no new samples"):
            replay(S, inventory, inputs, initial, [*history, history[-1]])
        with self.assertRaisesRegex(ValueError, "invalid historical checkpoint"):
            replay(S, inventory, dict(inputs, **{"lifecycle.elf": "0"*64}), initial, history)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shutil.copyfile(S / "pair.json", root / "pair.json")
            logs = json.loads(gzip.decompress((S / "standard.json.gz").read_bytes()))
            path = root / "standard.json.gz"
            for changed, reason in [
                    (dict(logs, extra=""), "unexpected archived log set"),
                    (dict(logs, **{"resident.jsonl": logs["resident.jsonl"][:-1]}), "torn resident"),
                    (dict(logs, **{"repeat.jsonl": " " + logs["repeat.jsonl"]}), "history changed")]:
                path.write_bytes(gzip.compress(encode(changed), compresslevel=1))
                with self.assertRaisesRegex(ValueError, reason):
                    replay(root, inventory, inputs, initial, history)

    def test_prefix_only(self):
        inv = read(X / "dependencies.json")
        for mode in ("standard", "exclusive"):
            raw = json.loads(gzip.decompress((S / (mode + ".json.gz")).read_bytes()))
            last = {}
            for file in (mode + "-anchor", "pair-initial", "pair-next", "pair-checkpoint",
                         "pair-reviewed", "pair-1", "pair-2", "pair-3", "pair-4", "pair-hour1", "pair-3000", "pair-hour2", "pair-3994", "pair-5004", "pair-6022", "pair-6209", "pair"):
                report = read(S / (file + ".json"))
                if file.startswith("pair"):
                    self.assertEqual(bind(inv, report["standard"], report["exclusive"], True), report)
                    report = report[mode]
                self.assertEqual(report["status"], "PREFIX_ONLY")
                data = {}
                for name, entry in report["logs"].items():
                    n = entry["bytes"]
                    self.assertGreaterEqual(n, last.get(name, 0))
                    last[name] = n
                    prefix = raw[name + ".jsonl"].encode()[:n]
                    self.assertEqual(sha(prefix), entry["sha256"])
                    data[name] = list(map(json.loads, prefix.splitlines()))
                inputs = report["inputs"]
                endurance(data["preflight"], {k: v for k, v in inputs.items() if k != "lifecycle.elf"}, minutes=0)
                record = dict(schema=1, inputs=inputs, logs=report["logs"])
                self.assertEqual(summarize(data, record, False, True, mode == "exclusive"), report)
                with self.assertRaises(ValueError):
                    summarize(data, record, False, False, mode == "exclusive")

    def check_platforms(self, base, linux, identity, commit, tree):
        for target in ("linux-x64", "linux-arm64", "windows-x64", "macos-arm64"):
            directory = linux if target == "linux-x64" else base / target
            report = read(directory / "rebuild.json")
            inv = read(directory / "dependencies.json")
            self.assertIs(report["dirty"], False)
            self.assertEqual(report["target"], target)
            self.assertEqual(report["commit"], commit)
            self.assertEqual(identity, dict(commit=commit, files=len(report["sources"]),
                             tree=tree, source_sha256=report["source_sha256"]))
            self.assertEqual(report["sources"], read(X / "rebuild.json")["sources"])
            self.assertEqual(sha(encode(report["sources"])), report["source_sha256"])
            self.assertEqual(inv["rebuild_sha256"], sha(encode(report)))
            for key in ("source_sha256", "commit", "target", "zip_sha256"):
                self.assertEqual(inv[key], report[key])
            for name, digest in report["matches"].items():
                if name != "README.md":
                    self.assertEqual(inv["files"][name]["sha256"], digest)
            if target.startswith("linux"):
                check_record(read(directory / "package-vectors.json"), inv,
                             read(RUN / "fixtures.json")[target]["host-vectors.elf"])

    def test_clean_platforms(self):
        from macos_inventory import closure
        root = RUN / "clean-1213"
        source = read(root / "source.json")
        self.check_platforms(root, root, source, "222c371c9809261159048203f4ef0f30fd83123c",
                             "94a5eefc4a4ec73503927433dcc319b6623d56ba")
        for target, outcomes in {
            "macos-arm64": ["inspect exit 0", "run exit 125"],
            "windows-x64": ["inspect exit 0", "admit exit 0", "run exit 42", "run exit 0", "run exit 124"],
            "linux-arm64": ["run passed", "recover passed", "valid passed"],
        }.items():
            directory = root / target
            self.assertEqual(read(directory / "source.json"), source)
            lines = (directory / "native.log").read_text().splitlines()
            self.assertIn(f"rc-{source['commit'][:12]} {target} checksums verified", lines)
            self.assertIn("installed operator policy, audit and redaction passed", lines)
            self.assertEqual([line for line in lines if line.startswith(
                ("inspect ", "admit ", "run ", "recover ", "valid "))], outcomes)
        mac = root / "macos-arm64"
        host = read(mac / "macos-host.json")
        inv = read(mac / "dependencies.json")
        self.assertEqual(host["direct_sha256"], sha(encode(inv)))
        self.assertEqual(host["controller"], inv["files"]["knix"]["sha256"])
        self.assertEqual(host["graph"], closure(inv["files"]["knix"], host["libraries"]))
        self.assertEqual(len(host["libraries"]), 80)
        self.assertEqual(set(host["cases"]), {"version", "sample", "reject"})
        self.assertEqual(len(set(host["cases"].values())), 1)

    def test_rehearsal(self):
        from ga_check import GATES
        from ga_dependencies import validate as dependencies
        from ga_reproduce import validate as reproduction
        base = RUN / "rehearsal"
        linux = base / "linux-x64"
        draft = base / "draft"
        commit = "acc37bce82d4ec6fdd240f09df7faa39d4e8506b"
        self.check_platforms(base, linux, read(base / "git-source.json"), commit,
                             "aa9c10aec556337d73abb48ed064bb27a2d6fcd4")
        inv = read(linux / "dependencies.json")
        binding = {k: inv[k] for k in ("commit", "zip_sha256", "rebuild_sha256")}
        binding["dependencies_sha256"] = sha(encode(inv))
        reproduction(read(linux / "reproduction.json"), binding, read(linux / "rebuild.json"))
        self.assertEqual(dependencies(lambda n: read(linux / n), inv), dict(modules=98, libraries=8, packages=9))
        self.check_runtime(linux, binding, legacy=True)
        self.check_runtime(linux, binding, "operator-run")
        review = read(base / "review-draft/O35.json")
        self.assertEqual(review["binding"], binding)
        self.assertEqual(review["checks"], dict.fromkeys(GATES["O35"][1].split(), "PENDING"))
        self.assertIsNone(review["findings"])
        self.assertEqual(review["review_ref"], "")
        from ga_check import PRODUCT_REFS
        for gate, fields in PRODUCT_REFS.items():
            row = read(base / "product-draft" / (gate + ".json"))
            self.assertEqual(row["binding"], binding)
            self.assertEqual(row["checks"], dict.fromkeys(GATES[gate][1].split(), "PENDING"))
            for field in (*fields, *(("support_from", "support_until") if gate == "O31" else ("pilot_id",))):
                self.assertEqual(row[field], "")
        decision = read(draft / "draft-decision.json")
        manifest = read(draft / "draft-input.json")
        self.assertEqual(decision["binding"], binding)
        self.assertEqual(decision["manifest_sha256"], sha(encode(manifest)))
        self.assertEqual(decision["status"], "HOLD")
        self.assertEqual(set(decision["gates"]), set(GATES))
        files = {"package.zip": binding["zip_sha256"], "rebuild.json": binding["rebuild_sha256"],
                 "dependencies.json": binding["dependencies_sha256"], "slo.json": sha((draft / "slo.json").read_bytes())}
        for gate, (_, checks) in GATES.items():
            row = read(draft / (gate + ".json"))
            files[gate + ".json"] = sha(encode(row))
            self.assertEqual(row["binding"], binding)
            self.assertEqual(row["checks"], {key: "PENDING" for key in checks.split()})
            self.assertEqual(decision["gates"][gate]["status"], "HOLD")
            self.assertEqual(decision["gates"][gate]["reason"], "incomplete checklist")
        self.assertEqual(manifest, dict(files=files, target="linux-x64", commit=commit, schema=1))

    def test_clean_preflight(self):
        from ga_dependencies import validate_complete
        from ga_reproduce import validate as reproduction
        from ga_operator import replay
        from ga_check import check_rollback, strict_json
        root = RUN / "clean-1213"
        report = read(root / "preflight.json")
        inventory = read(root / "dependencies.json")
        record = read(root / "rebuild.json")
        binding = {k: inventory[k] for k in ("commit", "zip_sha256", "rebuild_sha256")}
        binding["dependencies_sha256"] = sha(encode(inventory))
        self.assertEqual(report["binding"], binding)
        self.assertEqual(sha(encode(record)), binding["rebuild_sha256"])
        self.assertEqual(report["source"], read(root / "source.json"))
        self.assertEqual(record["sources"], read(X / "rebuild.json")["sources"])
        self.assertEqual(report["source"]["source_sha256"], sha(encode(record["sources"])))
        self.assertEqual(report["source"]["commit"], binding["commit"])
        reproduction(read(root / "reproduction.json"), binding, record)
        self.assertEqual(report["host"], validate_complete(lambda n: read(root / "host" / n), inventory))
        self.check_runtime(root, binding)
        trial = read(root / "runtime/runtime.json")
        self.assertEqual(report["runtime_tests"], len(trial["logs"]))
        rollback = check_rollback((root / "runtime/O39.log").read_bytes(), inventory, trial, trial)
        self.assertEqual(report["rollback_ns"], rollback["rollback_ns"])
        operator = {}
        for gate in ("O32", "O33"):
            operator.update(replay(gate, (root / "runtime" / (gate + ".log")).read_bytes(), record["matches"],
                                   trial["logs"][gate]["elapsed_ns"], strict_json))
        self.assertEqual(report["operator"], operator)
        self.assertEqual(report["applications"], applications(read(root / "runtime/applications.json")))
        matrix = read(root / "package-vectors.json")
        check_record(matrix, inventory, read(RUN / "fixtures.json")["linux-x64"]["host-vectors.elf"])
        self.assertEqual(report["vectors"], len(matrix["records"]))
        self.assertEqual(report["status"], "SMOKE_ONLY")
        self.assertEqual(report["smoke_sha256"], sha((root / "smoke/smoke.json").read_bytes()))
        self.check_smoke("smoke", root)
        for name in ("slo", "rate", "resident"):
            path = "rate-proof.json" if name == "rate" else f"rehearsal/verified/{name}-proof.json"
            self.assertEqual(read(root / f"arithmetic/{name}-proof.json"), read(RUN / path))

    @archive_proofs()
    def test_rehearsal_proofs(self):
        root = RUN / "rehearsal"
        self.check_proofs(root, root / "linux-x64")

    @archive_proofs()
    def test_clean_proofs(self):
        root = RUN / "clean-1213"
        self.assertEqual(self.check_proofs(root, root), read(root / "bindings.json"))
        for name in ("rate", "resident", "slo"):
            self.assertEqual((root / f"verified/{name}-proof.json").read_bytes(),
                             (root / f"arithmetic/{name}-proof.json").read_bytes())

    def check_proofs(self, root, linux):
        from ga_proofs import TARGETS, audit, artifacts, export_verified
        import tempfile
        verified = root / "verified"
        bindings, records = {}, {}
        for target in TARGETS:
            directory = linux if target == "linux-x64" else root / target
            inv = read(directory / "dependencies.json")
            records[target] = read(directory / "rebuild.json")
            binding = {k: inv[k] for k in ("commit", "zip_sha256", "rebuild_sha256")}
            bindings[target] = dict(binding, dependencies_sha256=sha(encode(inv)))
        inventory = read(linux / "dependencies.json")
        audit(verified, records, bindings, inventory)
        with tempfile.TemporaryDirectory() as scratch:
            out = Path(scratch) / "verified"
            export_verified(verified, out, records, bindings, inventory)
            expected = {p.relative_to(verified): p.read_bytes() for p in artifacts(verified).values()}
            self.assertEqual({p.relative_to(out): p.read_bytes() for p in out.rglob("*") if p.is_file()}, expected)
            # Also verify exporting with optional checkpoint + cancellation Z3 proofs and rejecting tampered copies.
            for extra in ("checkpoint-proof.json", "cancellation-proof.json"):
                (out / extra).write_bytes((RUN / extra).read_bytes())
            extended = out.parent / "extended"
            export_verified(out, extended, records, bindings, inventory)
            self.assertEqual(len([p for p in extended.rglob("*") if p.is_file()]),
                             len(expected) + sum(not (verified / e).is_file() for e in ("checkpoint-proof.json", "cancellation-proof.json")))
            bad_cancel = out.parent / "bad-cancel"
            (out / "cancellation-proof.json").write_bytes(b"{}")
            with self.assertRaises((KeyError, ValueError)):
                export_verified(out, bad_cancel, records, bindings, inventory)
            self.assertFalse(bad_cancel.exists())
            (out / "cancellation-proof.json").unlink()
            (out / "checkpoint-proof.json").unlink()
            with self.assertRaisesRegex(ValueError, "already exists"):
                export_verified(verified, out, records, bindings, inventory)
            dest = out.parent / "failed"
            (out / "release-proofs.json").write_bytes(b"{}")
            with self.assertRaises((KeyError, ValueError)):
                export_verified(out, dest, records, bindings, inventory)
            self.assertFalse(dest.exists())
            (out / "solver-logs.json.gz").unlink()
            with self.assertRaises(FileNotFoundError):
                export_verified(out, dest, records, bindings, inventory)
            self.assertFalse(dest.exists())
        for target in TARGETS:
            mixed = dict(bindings)
            mixed[target] = dict(bindings[target], zip_sha256=read(RUN / target / "rebuild.json")["zip_sha256"])
            with self.assertRaisesRegex(ValueError, "proof package mismatch " + target):
                audit(verified, records, mixed, inventory)
        return bindings

    def test_smoke_only(self):
        for name in ("smoke", "rss-smoke"):
            with self.subTest(name=name):
                self.check_smoke(name)

    def check_smoke(self, name, linux=RUN / "rehearsal/linux-x64"):
        from stability import LOGS, smoke_summary
        inv = read(linux / "dependencies.json")
        smoke = linux / name
        report = read(smoke / "smoke.json")
        self.assertEqual(report["status"], "SMOKE_ONLY")
        self.assertEqual(report["zip_sha256"], inv["zip_sha256"])
        inputs = report["inputs"]
        for name in ("knix", "knix-bootstrap"):
            self.assertEqual(inputs[name], inv["files"][name]["sha256"])
        self.assertEqual(inputs["concurrent.elf"], read(RUN / "fixtures.json")["linux-x64"]["concurrent.elf"])
        for mode in ("standard", "exclusive"):
            folder = smoke / mode / "evidence"
            exclusive = mode == "exclusive"
            logs, data = {}, {}
            for name in LOGS:
                path = folder / (name + ".jsonl")
                data[name] = rows(path)
                logs[name] = dict(bytes=path.stat().st_size, sha256=sha(path.read_bytes()))
            record = dict(schema=1, inputs=inputs, logs=logs)
            self.assertEqual(smoke_summary(data, record.copy(), exclusive), report["modes"][mode])
            with self.assertRaises(ValueError):
                summarize(data, record.copy(), False, False, exclusive)
            with self.assertRaises(ValueError):
                smoke_summary(data, record.copy(), not exclusive)
            for key in LOGS:
                with self.assertRaises(ValueError, msg=key):
                    smoke_summary(dict(data, **{key: data[key][:-1]}), record.copy(), exclusive)

    def test_operator_receipts(self):
        from ga_check import strict_json
        from ga_operator import archived_hash, replay
        linux = RUN / "rehearsal/linux-x64"
        folder = linux / "operator-run"
        files = read(linux / "rebuild.json")["matches"]
        for gate in ("O32", "O33"):
            raw = (folder / (gate + ".log")).read_bytes()
            duration = read(folder / "runtime.json")["logs"][gate]["elapsed_ns"]
            for invalid in ((linux / "runtime" / (gate + ".log")).read_bytes(), raw + raw):
                with self.assertRaisesRegex(ValueError, "missing or duplicate"):
                    replay(gate, invalid, files, duration, strict_json)
            with self.assertRaises(ValueError):
                replay(gate, raw, dict(files, knix="0"*64), duration, strict_json)
            with self.assertRaisesRegex(ValueError, "log content"):
                replay(gate, raw + b"unexpected line\n", files, duration, strict_json)
            self.assertNotIn(b"private-policy-value", raw)
            self.assertNotIn(b"private-test", raw)
            self.assertNotIn(b"hello from knix", raw)
        prefix = b"operator evidence "
        payload, = [line[len(prefix):] for line in raw.splitlines() if line.startswith(prefix)]
        def reject(changed):
            with self.assertRaises(ValueError):
                replay("O33", raw.replace(payload, json.dumps(changed).encode()), files, duration, strict_json)
        for name, key, value in (("busy", "outcome", "returned"), ("timeout", "outcome", "timed_out"),
                                 ("write", "changed", []), ("write", "previous_sha256", "0"*64),
                                 ("bare", "image_sha256", "0"*64), ("stale", "policy_sha256", "0"*64),
                                 ("exclusive", "launch_elapsed_ns", False), ("missing", "exit", 2),
                                 ("write", "args", ["unexpected"])):
            changed = strict_json(payload)
            item = changed["reports"][name]
            item["report"][key] = value
            item["archived_sha256"] = archived_hash(item["report"])
            reject(changed)
        changed = strict_json(payload)
        changed["reports"]["write"]["archived_sha256"] = "0"*64
        reject(changed)
        for key in ("rejected", "reports", "unavailable"):
            changed = strict_json(payload)
            changed[key].popitem()
            reject(changed)

    def test_package_runtime(self):
        self.check_runtime(X, read(X / "release-proofs.json")["packages"]["linux-x64"]["binding"], legacy=True)

    def test_rollback_receipts(self):
        from ga_check import check_rollback, rollback_report
        rc = read(ROOT / "docs/rc-1bcf175.json")
        for target, old in rc["targets"].items():
            directory = RUN / "rehearsal" / target
            inventory = read(directory / "dependencies.json")
            previous = dict(previous_commit=rc["sha"], previous_zip_sha256=old["zip"],
                            previous_controller=old["binaries"]["knix.exe" if target == "windows-x64" else "knix"])
            log = (directory / ("rollback-run/O39.log" if target == "linux-x64" else "O39.log")).read_bytes()
            report = rollback_report(log, inventory, previous)
            with self.assertRaises(ValueError):
                rollback_report(log + log, inventory, previous)
            receipt, = [json.loads(line[len(b"rollback evidence "):])
                        for line in log.splitlines() if line.startswith(b"rollback evidence ")]
            for key, value in (("rollback_ns", False), ("quarantined", "0"*64),
                               ("switch_exits", [72, 71]), ("probes", receipt["probes"][:-1])):
                broken = b"rollback evidence " + json.dumps(dict(receipt, **{key: value})).encode()
                with self.assertRaisesRegex(ValueError, "rollback state"):
                    rollback_report(broken, inventory, previous)
            if target == "linux-x64":
                trial = read(directory / "rollback-run/runtime.json")
                self.check_runtime(directory, dict(commit=inventory["commit"], zip_sha256=inventory["zip_sha256"],
                                   rebuild_sha256=inventory["rebuild_sha256"], dependencies_sha256=sha(encode(inventory))),
                                   "rollback-run", legacy=True)
                self.assertEqual(check_rollback(log, inventory, trial, previous), report)
                for key, value in previous.items():
                    with self.assertRaisesRegex(ValueError, "approved rollback"):
                        check_rollback(log, inventory, trial, dict(previous, **{key: "0"*len(value)}))
                trial["logs"]["O39"]["elapsed_ns"] = report["rollback_ns"] - 1
                with self.assertRaisesRegex(ValueError, "invalid rollback duration"):
                    check_rollback(log, inventory, trial, previous)

    # All runtime archives in this suite predate the change from 16 to 192 slots.
    @patch("mount_matrix.capacity", new=lambda: 16)
    def check_runtime(self, package, binding, folder="runtime", *, legacy=False):
        directory = package / folder
        def blob(name):
            return ((package if name == "rebuild.json" else directory) / name).read_bytes()
        def receipt(name):
            if name == "O39.json":
                return dict(previous_controller=read(ROOT / "docs/rc-1bcf175.json")
                            ["targets"]["linux-x64"]["binaries"]["knix"])
            return json.loads(blob(name))
        for gate in TRIALS:
            # The original archives predate structured O32/O33 receipts.
            audit = runtime_logs if legacy else runtime
            audit(gate, receipt, blob, binding, previous_controller=receipt("O39.json")["previous_controller"])
        self.assertEqual(applications(receipt("applications.json")), 15)
        recovery(receipt, receipt("O39.json")["previous_controller"], receipt("rebuild.json")["matches"]["knix"])

    def test_workloads(self):
        inv = read(X / "dependencies.json")
        self.assertEqual(applications(read(X / "applications.json")), 15)
        prior = read(DATA / "writev/linux-x64.json")
        recovery(lambda name: read(X / name), prior["files"]["knix"]["sha256"], inv["files"]["knix"]["sha256"])
        pilot = read(X / "pilot.json")
        expected = read(X / "expectations.json")
        result = validate_pilot(pilot, inv, "engineering-sqlite-demo", expected)
        self.assertEqual(result, read(X / "measurements.json"))
        self.assertEqual(result["native"]["jobs"], 101)
        with self.assertRaises(ValueError):
            validate_pilot(dict(pilot, zip_sha256="0" * 64), inv, pilot["pilot_id"], expected)
        pilot["records"]["exclusive"][-1]["workspace"] = "0" * 64
        with self.assertRaises(ValueError):
            validate_pilot(pilot, inv, pilot["pilot_id"], expected)

    def test_rate_proof(self):
        from ga_rate_proof import validate, obligations, CHECK
        report = read(RUN / "rate-proof.json")
        arithmetic = read(X / "slo-proof.json")
        validate(report, arithmetic)
        report["cases"]["omitted-period"]["response"] = "unsat"
        with self.assertRaisesRegex(ValueError, "fractional rate proof"):
            validate(report, arithmetic)
        with self.assertRaisesRegex(ValueError, "different fractional"):
            list(obligations(CHECK.read_bytes().replace(b' * rate["seconds"]', b'')))

    def test_arithmetic_proof(self):
        from ga_arithmetic_proof import validate
        validate(read(X / "slo-proof.json"))
        for case, answer in (("p99", "sat"), ("recovery-control", "sat\n(define-fun n () Int 2)")):
            report = read(X / "slo-proof.json")
            report["cases"][case]["response"] = answer
            with self.assertRaises(ValueError):
                validate(report)

    def test_shared_wrong_result(self):
        inv = read(X / "dependencies.json")
        expected = read(X / "expectations.json")
        for index, phase in ((0, "run"), (-1, "recover")):
            for field in ("stdout", "workspace"):
                report = read(X / "pilot.json")
                for mode in report["records"].values():
                    mode[index][field] = "0" * 64
                with self.assertRaisesRegex(ValueError, "unexpected business result during " + phase):
                    validate_pilot(report, inv, report["pilot_id"], expected)
        for field in ("image", "dataset", "spec_sha256", "expectations_sha256"):
            report = read(X / "pilot.json")
            report[field] = "0" * 64
            with self.assertRaises(ValueError):
                validate_pilot(report, inv, report["pilot_id"], expected)

    def test_same_host_performance(self):
        for target in ("linux-x64", "linux-arm64"):
            directory = RUN / target
            previous = read(DATA / "writev" / (target + ".json"))
            fixture = read(RUN / "fixtures.json")[target]["concurrent.elf"]
            header = package_header(previous, read(directory / "dependencies.json"), fixture)
            for suffix in (("",) if target == "linux-x64" else ("", "-second")):
                repeat = "repeat64" if target == "linux-x64" else "repeat"
                summary = "metrics" if target == "linux-x64" else "stats"
                report = audit(rows(directory / ("workspace" + suffix + ".jsonl")), header=header)
                report["repeat64"] = repeat64(rows(directory / (repeat + suffix + ".jsonl")), header=header)
                self.assertEqual(report, read(directory / (summary + suffix + ".json")))


if __name__ == "__main__":
    unittest.main()
