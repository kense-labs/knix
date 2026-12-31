"""Check GA decisions with disposable signers and synthetic gate states."""
import itertools
import json
from datetime import timedelta
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import ga_check as ga
from archive_inputs import archive_proofs
from delivery import encode, sha

DATA = ROOT / "docs/evidence/ga-dev"
LIMITS = dict(samples=100, max_p99_ns=99, min_jobs_sec=50, max_rss_bytes=200, max_recovery_ms=5)


def measurements():
    return {m: dict(elapsed_ns=list(range(100, 0, -1)), jobs=50, wall_ns=10**9,
                    peak_rss_bytes=200, recovery_ms=5) for m in ("standard", "exclusive", "native")}


class Decisions(unittest.TestCase):
    def test_pilot_stream_digest(self):
        from io import BytesIO
        from ga_pilot import stream_digest

        class ShortReads(BytesIO):
            def read(self, size=-1):
                if not 0 < size <= 65536:
                    raise AssertionError("unbounded pilot read")
                return super().read(min(size, 997))

        payload = bytes(range(256)) * 4097
        for length in (0, 1, 996, 997, 998, 65535, 65536, 65537, len(payload)):
            value = payload[:length]
            for stream in (BytesIO(value), ShortReads(value)):
                self.assertEqual(stream_digest(stream), sha(value))

    def test_all_gate_states(self):
        self.assertEqual(set(ga.GATES), {f"O{i}" for i in range(31, 41)})
        # Model every gate as missing, held or passed. Only one state may qualify.
        accepted = []
        for states in itertools.product((None, "HOLD", "PASS"), repeat=10):
            rows = {g: dict(status=s) for g, s in zip(ga.GATES, states) if s}
            if ga.ready(rows):
                accepted.append(states)
        self.assertEqual(accepted, [("PASS",)*10])

    def test_slo(self):
        self.assertEqual(ga.performance(measurements(), LIMITS)["standard"]["p99_ns"], 99)
        for key, value in (("samples", 99), ("max_p99_ns", 98), ("min_jobs_sec", 51),
                           ("max_rss_bytes", 199), ("max_recovery_ms", 4), ("samples", True)):
            with self.assertRaises(ValueError):
                ga.performance(measurements(), dict(LIMITS, **{key: value}))
        with self.assertRaises(ValueError):
            ga.performance(measurements(), {})
        with self.assertRaises(ValueError):
            ga.performance({"native": {}}, LIMITS)

    @unittest.skipUnless(sys.platform == "linux", "Linux pilot")
    def test_wait_exit(self):
        import os
        from time import monotonic_ns
        from unittest.mock import patch
        from ga_pilot import wait_exit
        with subprocess.Popen([sys.executable, "-c", "import time; time.sleep(0.1)"]) as proc:
            self.assertFalse(wait_exit(proc, monotonic_ns() + 10**6)[0])
            self.assertTrue(wait_exit(proc, monotonic_ns() + 10**10)[0])
            with patch.object(os, "pidfd_open", side_effect=OSError, create=True):
                self.assertEqual(wait_exit(proc, monotonic_ns() + 10**10), (True, "waitid"))
            self.assertEqual(proc.wait(), 0)

    def test_cancellation_states(self):
        from ga_pilot import check_cancellation, MODES
        deadline = 100_000_000
        timeout = sha(b"knix: guest timed out\n")
        # Millisecond timeout is 100. Cover both sides of the 50 ms guest tolerance,
        # the exact native deadline, and a kill request recorded after exit.
        states = itertools.product(MODES, (-9, 0, 124, 125), (sha(b""), timeout),
                                   (None, deadline-1, deadline, deadline+1),
                                   (49_999_999, 50_000_000, deadline-1, deadline, deadline+1))
        for mode, rc, error, sent, elapsed in states:
            row = dict(exit=rc, stderr=error, kill_sent_ns=sent, elapsed_ns=elapsed, marker_sha256=sha(b""))
            try:
                check_cancellation(row, mode, 100)
                accepted = True
            except ValueError:
                accepted = False
            if mode == "native":
                expected = rc == -9 and sent in (deadline, deadline+1) and elapsed >= sent
            else:
                expected = (rc, error, sent) == (124, timeout, None) and elapsed >= 50_000_000
            self.assertEqual(accepted, expected, (mode, row))

    def test_fractional_rate(self):
        samples = measurements()
        for mode in samples.values():
            mode.update(jobs=100, wall_ns=300 * 10**9, elapsed_ns=[3 * 10**9] * 100)
        limits = dict(LIMITS, min_jobs_sec=dict(jobs=1, seconds=3), max_p99_ns=3 * 10**9)
        ga.performance(samples, limits)
        for value in (0, .33, False, {"jobs": 1}, {"jobs": True, "seconds": 1},
                      {"jobs": 1, "seconds": 0}, {"jobs": 1, "seconds": 3, "extra": 1}):
            with self.assertRaisesRegex(ValueError, "throughput SLO"):
                ga.performance(samples, dict(limits, min_jobs_sec=value))
        samples["exclusive"]["wall_ns"] += 1
        with self.assertRaisesRegex(ValueError, "exclusive throughput"):
            ga.performance(samples, limits)

    def test_recovery(self):
        def read(name):
            return json.loads((DATA / "writev/linux-x64" / ("recovery.json" if name == "exclusive.json" else name)).read_bytes())
        trial = read("sqlite-delete-exit.json")["upgrade"]
        old, new = trial["create"]["controller"], trial["recover"]["controller"]
        ga.recovery(read, old, new)
        trial["recover"]["exit"] = 1
        with self.assertRaises(ValueError):
            ga.recovery(lambda n: {"upgrade": trial} if n == "sqlite-delete-exit.json" else read(n), old, new)

    def test_workspace_receipt(self):
        import mount_matrix
        limit = mount_matrix.capacity()
        rows = mount_matrix.expected_rows(limit)
        self.assertEqual(limit, 192)
        self.assertEqual(rows[191]["exclusive"], 0)
        self.assertEqual(rows[192], dict(read_only=192, no_workspace=42, full=126, full_shared=126))
        logs = {"integration.log": b"Linux ELF runner integration passed",
                "mounts.log": b"Linux workspace selection passed 1155 launches"}
        files = {"knix": "controller", "example.elf": "fixture"}

        def check():
            trials = {name: dict(test=test, exit=0, elapsed_ns=1, sha256=sha(logs[name + ".log"]))
                      for name, test, _ in ga.TRIALS["O36"]}
            inputs = {"runtime.json": dict(schema=1, binding={}, logs=trials),
                      "rebuild.json": dict(matches=files),
                      "mounts.json": dict(controller="controller", fixture="fixture", rows=rows)}
            ga.runtime_logs("O36", inputs.__getitem__, logs.__getitem__, {}, previous_controller=None)

        check()
        rows[-1]["full_shared"] = 0
        with self.assertRaisesRegex(ValueError, "workspace mount matrix"):
            check()
        rows = mount_matrix.expected_rows(16)
        with self.assertRaisesRegex(ValueError, "workspace mount matrix"):
            check()
        logs["mounts.log"] = b"Linux workspace selection passed 99 launches"
        with self.assertRaisesRegex(ValueError, "workspace launch count"):
            check()

    def test_candidate_source(self):
        from ga_candidate import check_source, build
        from ga_fixture import synthetic_zip
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            binding, _ = synthetic_zip(root)
            tree = root / "synthetic"
            (tree / ".git/info/exclude").write_text("/build/\n")
            commit = binding["commit"]
            check_source(tree, commit)
            record = json.loads((root / "rebuild.json").read_bytes())
            required = {"k.kcl", "k.lock", "src/k.kcl", "src/k.lock", "tests/fixtures/k.kcl",
                        "tests/fixtures/k.lock", "scripts/linux_clock.S", "scripts/linux_clock.ld",
                        "scripts/darwin_x64.S", "scripts/compiler_inventory.py", "tests/fixtures/proc_status.c"}
            self.assertFalse(required - record["sources"].keys())
            result = ga.source_identity(record, tree)
            self.assertEqual(result["source_sha256"], record["source_sha256"])
            self.assertEqual(result["tree"], subprocess.check_output(
                ["git", "rev-parse", "HEAD^{tree}"], cwd=tree, text=True).strip())
            for error in ("changed", "missing", "extra"):
                sources = dict(record["sources"])
                if error == "missing":
                    del sources["Makefile"]
                elif error == "extra":
                    sources["extra.k"] = sha(b"uncommitted")
                else:
                    sources["Makefile"] = sha(b"changed")
                altered = dict(record, sources=sources, source_sha256=sha(encode(sources)))
                with self.assertRaisesRegex(ValueError, "different committed input"):
                    ga.source_identity(altered, tree)
            with self.assertRaisesRegex(ValueError, "different source revision"):
                ga.source_identity(dict(record, commit="1"*40), tree)
            with self.assertRaisesRegex(ValueError, "requested commit"):
                check_source(tree, commit[:12])
            with self.assertRaises(FileExistsError):
                build(root, commit)
            (tree / "extra").touch()
            with self.assertRaisesRegex(ValueError, "clean checkout"):
                check_source(tree, commit)
            (tree / "extra").unlink()
            (tree / "docs/candidate.md").write_text("changed")
            self.assertEqual(ga.source_identity(record, tree), result)
            with self.assertRaisesRegex(ValueError, "clean checkout"):
                check_source(tree, commit)

    def test_draft_does_not_attest(self):
        from ga_fixture import synthetic_zip
        from ga_manifest import prepare
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            binding, _ = synthetic_zip(root)
            prepare(root, binding["commit"], draft=True)
            self.assertEqual(json.loads((root / "O34.json").read_bytes())["checkpoint_sha256"], [])
            for gate in ga.GATES:
                checks = json.loads((root / (gate + ".json")).read_bytes())["checks"]
                self.assertEqual(set(checks.values()), {"PENDING"})
            with self.assertRaises(ValueError):
                prepare(root, binding["commit"])
            self.assertFalse((root / "rc.json").exists())

    def test_product_review(self):
        today = ga.date.today().isoformat()
        scope = dict(target=ga.TARGET, version="rc-" + "a"*12, page_bytes=4096, trusted_offline=True,
                     bare_metal=True, non_root=True, support_from=today, support_until=today,
                     support_scope_ref="scope", exit_conditions_ref="exit")
        acceptance = dict(pilot_id="customer", **dict.fromkeys(ga.PRODUCT_REFS["O40"], "ref"))
        def check(gate, record):
            return ga.product_review(gate, record, "a"*40, lambda name: dict(pilot_id="customer"))
        self.assertEqual(check("O31", scope)["support_until"], today)
        self.assertTrue(check("O40", acceptance)["pilot_matched"])
        for field, value in (("support_until", "2000-01-01"), ("support_from", "9999-12-31"),
                             ("support_from", "2025-02-29"), ("support_from", "20250101"),
                             ("target", "linux-arm64"), ("version", "dev-" + "a"*12),
                             ("page_bytes", 4096.0), ("trusted_offline", 1), ("bare_metal", False),
                             ("non_root", False)):
            with self.assertRaises(ValueError, msg=field):
                check("O31", {**scope, field: value})
        for gate, row in (("O31", scope), ("O40", acceptance)):
            for field in ga.PRODUCT_REFS[gate]:
                for value in (" ", "PENDING", None, "tbd", "a\nb"):
                    with self.assertRaises(ValueError, msg=field):
                        check(gate, {**row, field: value})
        for pilot in ("engineering-demo", "PENDING", "", " customer"):
            with self.assertRaises(ValueError):
                ga.product_review("O40", dict(acceptance, pilot_id=pilot), "a"*40,
                                  lambda name: dict(pilot_id=pilot))

    def test_product_state_space(self):
        # Two dates on each side of today cover all relative orderings.
        today = ga.date.today()
        for start, end in itertools.product(range(-2, 3), repeat=2):
            scope = dict(target=ga.TARGET, version="rc-" + "a"*12, page_bytes=4096, trusted_offline=True,
                         bare_metal=True, non_root=True, support_scope_ref="scope", exit_conditions_ref="exit",
                         support_from=(today + timedelta(days=start)).isoformat(),
                         support_until=(today + timedelta(days=end)).isoformat())
            try:
                ga.product_review("O31", scope, "a"*40, None)
                valid = True
            except ValueError:
                valid = False
            self.assertEqual(valid, end >= max(0, start))
        # Two customer IDs expose disagreement. Include empty, pending and demo IDs.
        ids = ("A", "B", "", "PENDING", "Engineering-demo")
        for values in itertools.product(ids, repeat=4):
            rows = dict(zip(("O36.json", "O37.json", "pilot.json"), values[:3]))
            acceptance = dict(pilot_id=values[3], **dict.fromkeys(ga.PRODUCT_REFS["O40"], "ref"))
            try:
                ga.product_review("O40", acceptance, "a"*40, lambda name: dict(pilot_id=rows[name]))
                valid = True
            except ValueError:
                valid = False
            self.assertEqual(valid, values in (("A",)*4, ("B",)*4))

    def test_review_states(self):
        # Enumerate one finding over severity, resolution, retest and fix presence.
        commit = "a"*40
        record = dict(review_ref="review", target=ga.TARGET)
        item = dict(id="F1", target=ga.TARGET, owner_ref="owner")
        from unittest.mock import patch
        with patch.object(ga, "verify_fixes") as verify:
            states = itertools.product(("low", "medium", "high", "critical", "unknown"),
                                       ("closed", "accepted", "open"), ("PASS", "FAIL", None), (commit, None))
            for severity, disposition, retest, fix in states:
                finding = dict(item, severity=severity, disposition=disposition, retest=retest, fix_commit=fix)
                verify.reset_mock()
                try:
                    result = ga.independent_review(dict(record, findings=[finding]), commit, ROOT)
                except ValueError:
                    result = None
                closed = (disposition, retest, fix) == ("closed", "PASS", commit) and severity != "unknown"
                accepted = (disposition, retest, fix) == ("accepted", None, None) and severity in ("low", "medium")
                if closed or accepted:
                    self.assertEqual(result, dict(total=1, closed=int(closed), accepted=int(accepted)))
                    verify.assert_called_once_with(ROOT, commit, {commit} if closed else set())
                else:
                    self.assertIsNone(result, finding)
            valid = dict(item, severity="low", disposition="accepted", fix_commit=None, retest=None)
            for rows in (None, [valid, valid], [dict(valid, target="linux-arm64")], [dict(valid, owner_ref="")]):
                with self.assertRaises(ValueError):
                    ga.independent_review(dict(record, findings=rows), commit, ROOT)

    def test_review_history(self):
        from ga_source import verify_fixes
        with tempfile.TemporaryDirectory() as tmp:
            def git(*args):
                return subprocess.check_output(["git", "-c", "user.name=Fixture", "-c",
                    "user.email=fixture@example.invalid", *args], cwd=tmp).decode().strip()
            git("init", "-q")
            git("commit", "--allow-empty", "--no-gpg-sign", "-qm", "base")
            first = git("rev-parse", "HEAD")
            git("commit", "--allow-empty", "--no-gpg-sign", "-qm", "candidate")
            second = git("rev-parse", "HEAD")
            verify_fixes(tmp, second, {first, second})
            verify_fixes(tmp, second, set())
            for invalid in ("0"*40, git("rev-parse", "HEAD^{tree}")):
                with self.assertRaisesRegex(ValueError, "candidate absent"):
                    verify_fixes(tmp, invalid, set())
            for invalid in (second, "0"*40, git("rev-parse", "HEAD^{tree}")):
                with self.assertRaisesRegex(ValueError, "absent"):
                    verify_fixes(tmp, first, {invalid})

    @archive_proofs()
    def test_signed_owner_mismatch(self):
        from ga_fixture import prepare, sign
        from ga_manifest import prepare as inventory
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = json.loads(prepare(root, LIMITS, measurements()))
            (root / "rc.json").unlink()
            finding = dict(id="F1", target=ga.TARGET, owner_ref="owner", severity="critical",
                           disposition="closed", retest="PASS", fix_commit="0"*40)
            for gate, change, reason in (("O35", dict(findings=[finding]), "review fix absent from candidate history"),
                                         ("O34", dict(checkpoint_sha256=[]), "O34 checkpoint history mismatch"),
                                         ("O31", dict(support_until="2000-01-01"), "invalid support period"),
                                         ("O40", dict(pilot_id="other"), "unconfirmed customer pilot")):
                path = root / (gate + ".json")
                original = path.read_bytes()
                path.write_bytes(encode(dict(json.loads(original), **change)))
                with self.assertRaisesRegex(ValueError, reason):
                    inventory(root, manifest["commit"], source=root / "synthetic")
                self.assertFalse((root / "rc.json").exists())
                manifest["files"][path.name] = sha(path.read_bytes())
                raw = encode(manifest)
                for role in {owner for owner, _ in ga.GATES.values()}:
                    (root / (role + ".sig")).write_bytes(sign(root / "trust" / role, "knix-ga", raw))
                report = ga.evaluate(raw, root, root / "trust", source=root / "synthetic")
                self.assertEqual(report["status"], "HOLD")
                self.assertEqual(report["gates"][gate]["reason"], reason)
                self.assertEqual([g for g, r in report["gates"].items() if r["status"] == "HOLD"], [gate])
                path.write_bytes(original)
                manifest["files"][path.name] = sha(original)

    @archive_proofs()
    def test_signed_checkpoint_omission(self):
        from ga_archive import replay
        from ga_fixture import prepare, sign
        from ga_manifest import prepare as inventory
        from ga_progress import archive
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            prepare(root, LIMITS, measurements())
            repo = root / "synthetic"
            def read(name):
                return json.loads((root / name).read_bytes())

            initial, middle = read("pair-initial.json"), read("intermediate.json")
            inv = read("dependencies.json")
            inputs = initial["standard"]["inputs"]
            # Standard advanced first, then exclusive caught up.
            early = ga.bind(inv, middle["standard"], initial["exclusive"], True)
            archive(root, early, root / "early")
            archive(root, middle, root / "middle")
            first = replay(root / "early", inv, inputs, initial, [])
            prior = replay(root / "middle", inv, inputs, initial, [early], first)
            (root / "retained.json").write_bytes(encode(prior))
            (root / "pair-history.json").write_bytes(encode([early, middle]))
            owner = read("O34.json")
            owner["checkpoint_sha256"] = prior["checkpoint_sha256"]
            (root / "O34.json").write_bytes(encode(owner))
            (root / "rc.json").unlink()
            inventory(root, inv["commit"], source=repo, prior_replay=root / "retained.json")
            manifest = read("rc.json")
            (root / "rc.json").unlink()

            def signed_decision():
                raw = encode(manifest)
                for role in {owner for owner, _ in ga.GATES.values()}:
                    (root / (role + ".sig")).write_bytes(sign(root / "trust" / role, "knix-ga", raw))
                return ga.evaluate(raw, root, root / "trust", source=repo)

            self.assertEqual(signed_decision()["status"], "READY_FOR_APPROVAL")
            # Both adjacent intervals still advance after losing the first observation.
            ga.check_intervals(initial, [middle], read("pair-final.json"))
            shortened = encode([middle])
            (root / "pair-history.json").write_bytes(shortened)
            with self.assertRaisesRegex(ValueError, "O34 checkpoint history mismatch"):
                inventory(root, inv["commit"], source=repo)
            self.assertFalse((root / "rc.json").exists())
            manifest["files"]["pair-history.json"] = sha(shortened)
            report = signed_decision()
            self.assertEqual(report["status"], "HOLD")
            self.assertEqual(report["gates"]["O34"]["reason"], "O34 checkpoint history mismatch")
            self.assertEqual([g for g, r in report["gates"].items() if r["status"] == "HOLD"], ["O34"])

    def test_observer_liveness(self):
        from ga_progress import running
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pid = root / "42"
            pid.mkdir()
            (pid / "cmdline").write_bytes(b"/usr/bin/python3\x00/tmp/soak.py\x00")
            (pid / "stat").write_text("42 (python) S 30")
            self.assertTrue(running(root, 42, "soak.py", 30))
            self.assertFalse(running(root, 42, "soak.py", 31))
            self.assertFalse(running(root, 42, "endurance.py", 30))
            (pid / "stat").write_text("42 (python) Z 30")
            self.assertFalse(running(root, 42, "soak.py", 30))

    def test_checkpoint_order_classes(self):
        from stability_pair import check_advance
        # Per-counter comparisons depend only on the sign of the change.
        def record(sizes):
            values = iter(sizes)
            return {mode: {"logs": {name: {"bytes": next(values)}
                                    for name in ("repeat", "resident", "endurance")}}
                    for mode in ("standard", "exclusive")}

        start = record([2] * 6)
        accepted = 0
        for sizes in itertools.product((1, 2, 3), repeat=6):
            if min(sizes) >= 2 and sum(sizes) > 12:
                check_advance(start, record(sizes))
                accepted += 1
            else:
                with self.assertRaises(ValueError):
                    check_advance(start, record(sizes))
        self.assertEqual(accepted, 63)

    def test_progress_intervals(self):
        from unittest.mock import patch
        from ga_progress import progress
        evidence = DATA / "ga-check/stability"
        initial = evidence / "pair-initial.json"
        earlier = evidence / "pair-3994.json"
        latest = evidence / "pair-5004.json"
        saved = json.loads(latest.read_bytes())
        args = (evidence, saved["commit"], True)
        with patch("ga_progress.paired", return_value=saved), patch("ga_progress.live_jobs", return_value={}):
            for history in ([initial], [earlier, earlier], [latest, earlier]):
                with self.assertRaisesRegex(ValueError, "no new samples|reversed checkpoint"):
                    progress(*args, history)
            self.assertEqual(progress(*args, [earlier], saving=True), (saved, {}))
            self.assertEqual(progress(*args, [latest]), (saved, {}))
            with self.assertRaisesRegex(ValueError, "no new samples"):
                progress(*args, [latest], saving=True)

    def test_progress_archive(self):
        import gzip
        from ga_progress import archive
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            report = {}
            row = b'{"minute": 1}\n'
            for mode in ("standard", "exclusive"):
                folder = root / mode / "evidence"
                folder.mkdir(parents=True)
                (folder / "endurance.jsonl").write_bytes(row + b'{"minute": 2}\n')
                report[mode] = dict(logs={"endurance": dict(bytes=len(row), sha256=sha(row))})
            archive(root, report, root / "copy")
            with self.assertRaisesRegex(ValueError, "already exists"):
                archive(root, report, root / "copy")
            for mode in report:
                raw = gzip.decompress((root / "copy" / (mode + ".json.gz")).read_bytes())
                self.assertEqual(json.loads(raw), {"endurance.jsonl": row.decode()})
            (folder / "endurance.jsonl").write_bytes(b"changed")
            with self.assertRaises(ValueError):
                archive(root, report, root / "broken")
            self.assertFalse((root / "broken").exists())
            (folder / "endurance.jsonl").write_bytes(row)
            archive(root, report, root / "broken")
            self.assertEqual(json.loads((root / "broken/pair.json").read_bytes()), report)

    def test_vector_matrix(self):
        record = json.loads((DATA / "host-vectors/after.json").read_bytes())
        record.update(fixture=sha(b"fixture"), bootstrap="boot", zip_sha256="zip")
        inv = dict(zip_sha256="zip", files={"knix": dict(sha256=record["controller"]),
                                             "knix-bootstrap": dict(sha256="boot")})
        ga.vectors(record, inv, b"fixture")
        for change in (dict(controller="other"), dict(bootstrap="other"),
                       dict(records=record["records"][:-1]), dict(fixture="other")):
            with self.assertRaises(ValueError):
                ga.vectors(dict(record, **change), inv, b"fixture")
        record["records"][0]["data"] = ""
        with self.assertRaises(ValueError):
            ga.vectors(record, inv, b"fixture")

    def test_invalid_manifest_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = root / "rc.json"
            out = root / "out"
            manifest.write_text('{"schema":1,"schema":2}')
            p = subprocess.run([sys.executable, ga.__file__, "--manifest", manifest,
                                "--evidence", root, "--out", out], capture_output=True)
            self.assertEqual(p.returncode, 1)
            result = json.loads(out.read_bytes())
            self.assertEqual(result["status"], "HOLD")
            self.assertEqual(set(result["gates"]), set(ga.GATES))

    @archive_proofs()
    def test_signed_end_to_end(self):
        from ga_fixture import prepare
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            prepare(root, dict(LIMITS, min_jobs_sec=dict(jobs=1, seconds=3)), measurements(), with_findings=True)

            def run(label, code, source=root / "synthetic"):
                out = root / label
                self.assertFalse(out.exists(), label)
                p = subprocess.run([sys.executable, ga.ROOT / "scripts/ga_check.py", "--manifest", root / "rc.json",
                                    "--evidence", root, "--trust", root / "trust", "--out", out,
                                    "--source", source],
                                   capture_output=True)
                self.assertEqual(p.stderr, b"")
                report = json.loads(out.read_bytes())
                self.assertEqual(p.stdout.decode().strip(), report["status"])
                self.assertEqual(p.returncode, code, report)
                return report

            wrong = run("wrong-source", 1, ROOT)
            self.assertEqual(wrong["gates"]["O38"]["reason"], "different source revision")
            approved = run("approved", 0)
            self.assertEqual(approved["status"], "READY_FOR_APPROVAL")
            self.assertEqual(approved["gates"]["O32"]["inspected_machines"], [62, 183])
            self.assertEqual(approved["gates"]["O33"]["reports"], 9)
            self.assertEqual(approved["gates"]["O33"]["rejected"], 30)
            self.assertNotIn("policy_sha256", json.dumps(approved))
            self.assertEqual(approved["gates"]["O35"]["findings"], dict(total=2, closed=1, accepted=1))
            self.assertNotIn("synthetic-owner", json.dumps(approved))
            self.assertTrue(approved["gates"]["O40"]["pilot_matched"])
            self.assertEqual(approved["gates"]["O31"]["version"], "rc-" + approved["binding"]["commit"][:12])
            self.assertNotIn("synthetic-support_contact_ref", json.dumps(approved))
            self.assertEqual(approved["gates"]["O37"]["sampling"]["timing"], "pidfd")
            self.assertTrue(approved["gates"]["O34"]["checkpoint_proof"])
            self.assertTrue(approved["gates"]["O36"]["cancellation_proof"])
            self.assertEqual(approved["gates"]["O34"]["intermediate_checkpoints"], 1)
            self.assertEqual(approved["gates"]["O34"]["checkpoint_sha256"],
                             json.loads((root / "prior.json").read_bytes())["checkpoint_sha256"])
            for mode in ("standard", "exclusive"):
                rss = approved["gates"]["O34"]["resident_rss"][mode]
                self.assertEqual(rss["controller"]["change_bytes"], 0)
                self.assertEqual(rss["worker"]["first_median_bytes"], 100)
            self.assertEqual(approved["gates"]["O39"]["rollback"]["rollback_ns"], 1)
            self.assertEqual(approved["gates"]["O38"]["host"]["sources"], 48)
            identity = approved["gates"]["O38"]["source"]
            self.assertEqual(identity["commit"], approved["binding"]["commit"])
            self.assertEqual(identity["files"], len(json.loads((root / "rebuild.json").read_bytes())["sources"]))
            fixture = approved["gates"]["O37"]["concurrency_fixture"]
            self.assertEqual(fixture["source_status"], "PASS")
            for mode in ("standard", "exclusive"):
                self.assertEqual([r["throughput_vs_one"] for r in fixture["modes"][mode]], [1, 8, 32, 64])
            log = root / "exclusive/evidence/concurrency.jsonl"
            raw = log.read_bytes()
            log.write_bytes(raw.splitlines(keepends=True)[0])
            decision = run("truncated-matrix", 1)
            self.assertEqual({g for g, r in decision["gates"].items() if r["status"] == "HOLD"}, {"O34", "O37"})
            log.write_bytes(raw)
            for name, gate in (("O32.log", "O32"), ("O33.log", "O33"), ("O39.log", "O39"), ("pair-history.json", "O34"), ("pair-initial.json", "O34"), ("slo.json", "O37"), ("mounts.json", "O36"),
                               ("reproduction.json", "O38"), ("operator-sources.json", "O38"), ("output/table/report.json", "O35"),
                               ("rate-proof.json", "O37"), ("resident-proof.json", "O34"), ("checkpoint-proof.json", "O34"),
                               ("cancellation-proof.json", "O36")):
                file = root / name
                original = file.read_bytes()
                file.write_bytes(b"{}")
                result = run("changed-" + name.replace("/", "-"), 1)
                self.assertEqual(result["gates"][gate]["reason"], "digest mismatch " + name)
                self.assertEqual([k for k, r in result["gates"].items() if r["status"] == "HOLD"], [gate])
                file.write_bytes(original)
            file = root / "slo-proof.json"
            original = file.read_bytes()
            file.write_bytes(b"{}")
            result = run("changed-shared-solver", 1)
            self.assertEqual({g for g, r in result["gates"].items() if r["status"] == "HOLD"}, {"O34", "O36", "O37"})
            file.write_bytes(original)
            file = root / "expectations.json"
            original = file.read_bytes()
            file.write_bytes(b"{}")
            result = run("changed-expectations", 1)
            self.assertEqual({g for g, r in result["gates"].items() if r["status"] == "HOLD"}, {"O36", "O37"})
            file.write_bytes(original)
            allowed = root / "trust" / "allowed_signers"
            with allowed.open("a") as out:
                out.write("knix-review " + (root / "trust/product.pub").read_text())
            (root / "review.sig").write_bytes((root / "product.sig").read_bytes())
            conflict = run("conflict", 1)
            self.assertEqual(conflict["gates"]["O35"]["reason"], "review signer is not independent")
            (root / "review.sig").unlink()
            (root / "exclusive/evidence/resident.jsonl").unlink()
            (root / "O36.json").write_text("{}")
            (root / "sqlite-wal-timeout.json").write_text("{}")
            (root / "delivery.json.sig").unlink()
            decision = run("hold", 1)
            self.assertEqual(decision["status"], "HOLD")
            self.assertEqual({g for g, r in decision["gates"].items() if r["status"] == "HOLD"},
                             {"O34", "O35", "O36", "O37", "O38", "O39", "O40"})

    def check_preflight(self, work, source, commit, repo):
        from ga_preflight import preflight
        from stability import checkpoint, smoke_summary
        from test_stability import sample
        import shutil
        smoke = work / "smoke"
        smoke.mkdir()
        for name in ("package.zip", "rebuild.json", "dependencies.json"):
            shutil.copyfile(source / name, smoke / name)
        for name in ("lifecycle.elf", "concurrent.elf"):
            shutil.copyfile(source / "standard/build" / name, work / "fixtures" / name)
        host = dict(system="Linux", arch="x86_64", page_bytes=4096, uid=1, smoke=True, dev=False)
        (smoke / "host.json").write_bytes(encode(host))
        modes = {}
        for mode in ("standard", "exclusive"):
            directory = smoke / mode
            evidence = directory / "evidence"
            evidence.mkdir(parents=True)
            shutil.copytree(source / mode / "build", directory / "build")
            original = source / mode / "evidence"
            for name in ("concurrency", "preflight", "endurance"):
                old = "preflight" if name == "endurance" else name
                shutil.copyfile(original / (old + ".jsonl"), evidence / (name + ".jsonl"))
            with (original / "repeat.jsonl").open("rb") as stream:
                (evidence / "repeat.jsonl").write_bytes(b"".join(next(stream) for _ in range(10)))
            rows = [dict(sample(i), seconds=i) for i in range(1, 31)]
            if mode == "exclusive":
                for row in rows:
                    row["workspace"] = mode
            rows.append(dict(status="PASS", seconds=30))
            (evidence / "resident.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
            data, record = checkpoint(evidence, directory / "build", False)
            modes[mode] = smoke_summary(data, record, mode == "exclusive")
        summary = dict(status="SMOKE_ONLY", inputs=record["inputs"], modes=modes,
                       zip_sha256=sha((source / "package.zip").read_bytes()))
        (smoke / "smoke.json").write_bytes(encode(summary))
        result = preflight(work, source, commit, repo)
        self.assertEqual(result["status"], "SMOKE_ONLY")
        self.assertEqual((result["runtime_tests"], result["vectors"], result["applications"]), (13, 42, 15))
        for name, changed in (("smoke.json", dict(summary, status="PASS")), ("host.json", dict(host, smoke=False)),
                              ("package.zip", {}), ("standard/build/lifecycle.elf", {}),
                              ("exclusive/evidence/resident.jsonl", {})):
            path = smoke / name
            old = path.read_bytes()
            path.write_bytes(encode(changed))
            with self.assertRaises((KeyError, ValueError), msg=name):
                preflight(work, source, commit, repo)
            path.write_bytes(old)

    @archive_proofs()
    def test_review_collection(self):
        from ga_collect import collect
        from ga_fixture import prepare
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            source = work / "evidence"
            source.mkdir()
            rc = json.loads(prepare(source, LIMITS, measurements()))
            for alias in ("runtime", "pilot", "fixtures", "host"):
                (work / alias).symlink_to(source, target_is_directory=True)
            for name in ("package-vectors.json", "reproduction.json"):
                (work / name).symlink_to(source / name)
            (source / "file-vectors").mkdir()
            for name, key in (("report.json", "file-proof.json"), ("logs.json.gz", "file-solver-logs.json.gz")):
                (source / "file-vectors" / name).symlink_to(source / key)
            dest = work / "review"
            previous = [source / "intermediate.json"]
            repo = source / "synthetic"
            self.check_preflight(work, source, rc["commit"], repo)
            for history in ([], [source / "pair-initial.json"], previous * 2):
                with self.assertRaises(ValueError):
                    collect(work, source, dest, rc["commit"], history, source=repo)
                self.assertFalse(dest.exists())
            changed = json.loads(previous[0].read_bytes())
            changed["exclusive"]["rounds"] += 1
            (work / "changed.json").write_bytes(encode(changed))
            with self.assertRaisesRegex(ValueError, "historical summary mismatch"):
                collect(work, source, dest, rc["commit"], [work / "changed.json"], source=repo)
            self.assertFalse(dest.exists())
            prior = json.loads((source / "prior.json").read_bytes())
            prior["checkpoint_sha256"].insert(1, "0"*64)
            (work / "retained.json").write_bytes(encode(prior))
            with self.assertRaisesRegex(ValueError, "history differs"):
                collect(work, source, dest, rc["commit"], previous, source=repo, prior_replay=work / "retained.json")
            self.assertFalse(dest.exists())
            collect(work, source, dest, rc["commit"], previous, source=repo, prior_replay=source / "prior.json")
            for name, digest in rc["files"].items():
                if name.startswith("delivery.json") or name == "slo.json" or (
                        name.startswith("O") and name not in ("O32.log", "O33.log", "O39.log")):
                    continue
                self.assertEqual(sha((dest / name).read_bytes()), digest)
            for name in ("trust", "rc.json", "product.sig", "O31.json", "synthetic"):
                self.assertFalse((dest / name).exists())
            with self.assertRaises(ValueError):
                collect(work, source, dest, rc["commit"], previous, source=repo)
            for name in ("integration.log", "applications.json", "git.json", "sqlite-wal-exit.json",
                         "cancellation-proof.json"):
                path = source / name
                original = path.read_bytes()
                path.write_bytes(b"{}")
                with self.assertRaises((KeyError, ValueError), msg=name):
                    collect(work, source, work / "invalid", rc["commit"], previous, source=repo)
                self.assertFalse((work / "invalid").exists())
                path.write_bytes(original)
            # Also verify collect rejects a corrupted optional rate-proof.json when present.
            (source / "rate-proof.json").write_bytes(b"{}")
            with self.assertRaises((KeyError, ValueError), msg="rate-proof.json"):
                collect(work, source, work / "bad-rate", rc["commit"], previous, source=repo)
            self.assertFalse((work / "bad-rate").exists())
            (source / "rate-proof.json").unlink()
            # Verify manifest refuses tampered slo-proof.json or cancellation-proof.json before signing.
            from ga_manifest import prepare as make_manifest
            for bad_proof in ("slo-proof.json", "cancellation-proof.json"):
                p = source / bad_proof
                orig = p.read_bytes()
                (source / "rc.json").unlink()
                p.write_bytes(b"{}")
                with self.assertRaises((KeyError, ValueError), msg=bad_proof):
                    make_manifest(source, rc["commit"], source=repo)
                self.assertFalse((source / "rc.json").exists())
                p.write_bytes(orig)
                make_manifest(source, rc["commit"], source=repo)
            # Verify legacy manifest without cancellation-proof.json stays backward-compatible.
            (source / "cancellation-proof.json").unlink()
            (source / "rc.json").unlink()
            make_manifest(source, rc["commit"], source=repo)
            legacy_raw = (source / "rc.json").read_bytes()
            from ga_fixture import sign
            for role in {r for r, _ in ga.GATES.values()}:
                (source / (role + ".sig")).write_bytes(sign(source / "trust" / role, "knix-ga", legacy_raw))
            legacy = ga.evaluate(legacy_raw, source, source / "trust", rc["commit"], repo)
            self.assertEqual(legacy["status"], "READY_FOR_APPROVAL")
            self.assertIs(legacy["gates"]["O36"]["cancellation_proof"], False)
            (source / "pair-final.json").unlink()
            with self.assertRaises(FileNotFoundError):
                collect(work, source, work / "partial", rc["commit"], previous, source=repo)
            self.assertFalse((work / "partial").exists())

    def test_release_model_inputs(self):
        import ga_models
        self.assertFalse(ga_models.archived_suite())
        self.assertEqual(ga_models.property_count(), 1237 + 74 + 120)
        with archive_proofs():
            self.assertEqual(ga_models.property_count(), 924)
        for suite, count in (("decimal", 10), ("grants", 18), ("output", 12),
                             ("output/vector", 12), ("output/table", 12)):
            reference = ga_models.model_reference(suite)
            self.assertEqual(len(reference["properties"]), count)
            folder = {"decimal": "decimal_proof", "grants": "grant_proof"}.get(suite, "output_proof")
            for name, digest in reference["files"].items():
                path = ROOT / "tests" / ("formal" if name == "decimal.py" else folder) / name
                self.assertEqual(sha(path.read_bytes()), digest, path)

    def test_property_identity(self):
        from ga_models import property_digests
        text = ("Adding CPROVER library (x86_64)\n"
                "[entry.assertion.1] line 9 entry: SUCCESS\nVERIFICATION SUCCESSFUL\n")
        reference = property_digests({"proof": text})
        self.assertEqual(property_digests({"proof": "timing\n" + text}), reference)
        for change in (text.replace("SUCCESS", "FAILURE", 1), text.replace("line 9", "line 8")):
            self.assertNotEqual(property_digests({"proof": change}), reference)

    @archive_proofs()
    def test_solver_suite(self):
        import gzip
        logs = json.loads(gzip.decompress((DATA / "writev/solver-logs.json.gz").read_bytes()))
        ga.solver_suite(logs)
        for key, text in logs.items():
            shortened = "\n".join(line for line in text.splitlines() if not line.startswith("["))
            with self.assertRaises(ValueError):
                ga.solver_suite(dict(logs, **{key: shortened}))
            with self.assertRaises(ValueError):
                ga.solver_suite(dict(logs, **{key: "truncated"}))

    def test_detached_approval(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key = root / "key"
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], check=True)
            (root / "allowed_signers").write_text("knix-review " + key.with_suffix(".pub").read_text())
            raw = b"test-only"
            (root / "review").write_bytes(raw)
            subprocess.run(["ssh-keygen", "-Y", "sign", "-q", "-n", "knix-ga", "-f", key, root / "review"], check=True)
            self.assertTrue(ga.signature(raw, root, root, "review").startswith("SHA256:"))
            with self.assertRaises(ValueError):
                ga.signature(raw+b"!", root, root, "review")


if __name__ == "__main__":
    unittest.main()
