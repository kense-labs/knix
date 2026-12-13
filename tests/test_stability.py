"""Replay the initial lifecycle control and exercise the full O34 gate with synthetic data."""
import gzip
import json
from pathlib import Path
import tempfile
import unittest

from qualification import lifecycle
from stability import audit, batch_metrics, digest
from stability_pair import bind


class InitialControl(unittest.TestCase):
    def test_completed_repeat_only(self):
        evidence = Path(__file__).resolve().parents[1] / "docs/evidence/ga-dev"
        raw = gzip.decompress((evidence / "old-repeat.jsonl.gz").read_bytes())
        self.assertEqual(digest(raw), "100aac5d05d374a0b866f658382a8c2b69d49a20f1f5242157d37ff090a2ab3c")
        rows = list(map(json.loads, raw.splitlines()))
        self.assertEqual(lifecycle(rows, False, rounds=10000), 50000)
        self.assertTrue(all("workspace" not in row for row in rows))
        old = json.loads((evidence / "rebuild.json").read_bytes())["targets"]["linux-x64"]["matches"]
        current = json.loads((evidence / "writev/linux-x64.json").read_bytes())["files"]
        self.assertNotEqual(old["knix"], current["knix"]["sha256"])
        for name in ("o34-anchor", "standard-1729"):
            anchor = json.loads((evidence / (name + ".json")).read_bytes())
            for key in ("knix", "knix-bootstrap"):
                self.assertEqual(anchor["inputs"][key], old[key])
            meta = anchor["logs"]["repeat"]
            prefix = raw[:meta["bytes"]]
            self.assertEqual(digest(prefix), meta["sha256"])
            self.assertEqual(prefix.count(b"\n"), anchor["cases"])
            self.assertEqual(anchor["cases"] // 5, anchor["rounds"])


def metrics(width):
    return dict(status="PASS", width=width, workers=width, rss_sum=1024,
                ready_seconds=.5, elapsed=1., stage="complete",
                writeback_seconds=.1, exit_seconds=.3)


def periodic(minute):
    return dict(metrics(8), minute=minute, start=minute*60, finish=minute*60+2)


def sample(index):
    return dict(seconds=index*60, cycles=index*100, controller=dict(pid=7, rss=200, handles=4),
                worker=dict(pid=8, rss=100, handles=0))


class ResidentArithmetic(unittest.TestCase):
    def test_growth_limits(self):
        from resident_rss import excessive, median_twice, window_seconds
        from stability import resident
        self.assertEqual(window_seconds(1799), 449.75)
        self.assertEqual(window_seconds(1800), 600)
        self.assertEqual(median_twice([9, 1, 3]), 6)
        self.assertEqual(median_twice([9, 4, 1, 3]), 7)
        for before in (1, 83886080, 100000000, 10**18):
            limit = max(2*8388608, 2*before // 10)
            self.assertFalse(excessive(2*before, 2*before + limit))
            self.assertTrue(excessive(2*before, 2*before + limit + 1))
        rows = [sample(i) for i in range(1, 31)]
        rows.append(dict(status="PASS", seconds=1800))
        for row in rows[19:-1]:
            row["worker"]["rss"] += 8388608
        metrics = {}
        resident(rows, seconds=1800, rss=metrics)
        self.assertEqual(metrics["worker"], dict(first_samples=10, last_samples=11, first_median_bytes=100,
                                               last_median_bytes=8388708, change_bytes=8388608, idle_handles=0))
        for row in rows[19:-1]:
            row["worker"]["rss"] += 1
        with self.assertRaisesRegex(ValueError, "RSS growth"):
            resident(rows, seconds=1800)

    def test_rss_proof(self):
        from ga_resident_proof import validate
        verified = Path(__file__).resolve().parents[1] / "docs/evidence/ga-dev/ga-check/rehearsal/verified"
        arithmetic = json.loads((verified / "slo-proof.json").read_bytes())
        proof = json.loads((verified / "resident-proof.json").read_bytes())
        validate(proof, arithmetic)
        with self.assertRaises(ValueError):
            validate(proof, dict(arithmetic, solver_sha256="0"*64))
        for case in proof["cases"].values():
            answer = case["response"]
            case["response"] = "sat" if answer == "unsat" else "unsat"
            with self.assertRaises(ValueError):
                validate(proof, arithmetic)
            case["response"] = answer


class StabilityTests(unittest.TestCase):
    def write(self, name, rows, append=False):
        with (self.root / (name + ".jsonl")).open("a" if append else "w") as out:
            for row in rows:
                print(json.dumps(row), file=out)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.hashes = {}
        for name in ("knix", "knix-bootstrap", "concurrent.elf", "lifecycle.elf"):
            data = name.encode()
            (self.root / name).write_bytes(data)
            if name != "lifecycle.elf":
                self.hashes[name] = digest(data)
        self.write("preflight", [periodic(0), dict(status="PASS", minutes=0, sha256=self.hashes)])
        self.write("concurrency", map(metrics, (1, 8, 32, 64)))
        self.write("endurance", [periodic(0)])
        self.write("resident", [sample(1)])
        self.write("repeat", self.rounds(1))
        self.prefix = audit(self.root, self.root, partial=True)

    @staticmethod
    def rounds(count):
        for i in range(1, count+1):
            for index, case in enumerate(("maps", "maps", "exit", "timeout", "quota")):
                yield dict(attempt=i, mode="Knix" if index else "native", case=case, status="PASS",
                           cleanup="passed", exit=124 if case == "timeout" else 42, seconds=.1,
                           workers_checked=0 if case == "maps" else 2)

    def test_complete_and_partial(self):
        self.assertEqual(self.prefix["status"], "PREFIX_ONLY")
        with self.assertRaises(ValueError):
            audit(self.root, self.root, previous=self.prefix)
        self.write("repeat", self.rounds(10000))
        self.write("resident", map(sample, range(2, 4321)), append=True)
        self.write("resident", [dict(status="PASS", seconds=259200)], append=True)
        self.write("endurance", map(periodic, range(1, 10081)), append=True)
        self.write("endurance", [dict(status="PASS", minutes=10080, sha256=self.hashes)], append=True)
        report = audit(self.root, self.root, previous=self.prefix)
        self.assertEqual((report["status"], report["rounds"], report["batches"]), ("PASS", 10000, 10081))
        self.assertEqual(audit(self.root, self.root, partial=True)["status"], "PREFIX_ONLY")

    def test_replay_history(self):
        self.write("repeat", self.rounds(2))
        later = audit(self.root, self.root, partial=True)
        self.write("repeat", self.rounds(3))
        def replay(*history):
            return audit(self.root, self.root, partial=True, previous=self.prefix, history=history)
        self.assertEqual(replay(self.prefix, later)["rounds"], 3)
        with self.assertRaisesRegex(ValueError, "reversed"):
            replay(later, self.prefix)
        with self.assertRaisesRegex(ValueError, "historical summary"):
            replay(self.prefix, dict(later, rounds=4))
        with self.assertRaisesRegex(ValueError, "workspace mode"):
            replay(dict(later, workspace="exclusive"))
        with self.assertRaisesRegex(ValueError, "invalid historical"):
            replay(dict(later, inputs={}))
        rows = list(self.rounds(3))
        rows[6]["seconds"] += .1
        self.write("repeat", rows)
        self.assertEqual(replay(self.prefix)["rounds"], 3)
        with self.assertRaisesRegex(ValueError, "history changed"):
            replay(self.prefix, later)

    def test_current_pair_anchor(self):
        evidence = Path(__file__).resolve().parents[1] / "docs/evidence/ga-dev"
        package = json.loads((evidence / "provenance/linux-x64.json").read_bytes())
        pair = json.loads((evidence / "workspace/pair-initial.json").read_bytes())
        standard, exclusive = pair["standard"], pair["exclusive"]
        self.assertEqual(pair, bind(package, standard, exclusive, True))
        self.assertEqual(pair["status"], "PREFIX_ONLY")
        restored = json.loads((evidence / "workspace/pair-restored-1939.json").read_bytes())
        self.assertEqual(restored, bind(package, restored["standard"], restored["exclusive"], True))
        for mode in ("standard", "exclusive"):
            self.assertGreater(restored[mode]["rounds"], pair[mode]["rounds"])
            self.assertEqual(restored[mode]["inputs"], pair[mode]["inputs"])
        self.assertEqual(standard["inputs"], json.loads(
            (evidence / "workspace/standard-current.json").read_bytes())["inputs"])
        self.assertEqual(exclusive["inputs"], json.loads(
            (evidence / "workspace/exclusive-1729.json").read_bytes())["inputs"])
        old = json.loads((evidence / "standard-1729.json").read_bytes())
        with self.assertRaisesRegex(ValueError, "different binaries"):
            bind(package, old, exclusive, True)
        with self.assertRaisesRegex(ValueError, "incomplete paired run"):
            bind(package, standard, exclusive, False)
        with self.assertRaisesRegex(ValueError, "mixed workspace"):
            bind(package, exclusive, standard, True)
        for name in ("knix", "knix-bootstrap", "lifecycle.elf", "concurrent.elf"):
            edited = {**standard["inputs"], name: "0"*64}
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "different binaries"):
                bind(package, dict(standard, inputs=edited), exclusive, True)
            if name.startswith("knix"):
                with self.subTest(name=name), self.assertRaisesRegex(ValueError, "package mismatch"):
                    bind(package, dict(standard, inputs=edited), dict(exclusive, inputs=edited), True)

    def test_mixed_modes(self):
        with self.assertRaisesRegex(ValueError, "workspace mode"):
            audit(self.root, self.root, partial=True, exclusive=True)
        self.write("resident", [dict(sample(1), workspace="exclusive")])
        with self.assertRaisesRegex(ValueError, "workspace mode"):
            audit(self.root, self.root, partial=True)

    def test_misplaced_exemptions(self):
        for extra in (dict(mode="native"), dict(minutes=0)):
            self.write("endurance", [dict(periodic(0), workspace="exclusive", **extra)])
            with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, "workspace mode"):
                audit(self.root, self.root, partial=True)
        self.write("endurance", [periodic(0)])
        with self.assertRaisesRegex(ValueError, "checkpoint workspace mode"):
            audit(self.root, self.root, partial=True, previous=dict(self.prefix, workspace="exclusive"))

    def test_edited_prefix(self):
        self.write("resident", [dict(sample(1), seconds=59), sample(2)])
        with self.assertRaisesRegex(ValueError, "prefix changed"):
            audit(self.root, self.root, partial=True, previous=self.prefix)

    def test_torn_write(self):
        with (self.root / "repeat.jsonl").open("ab") as stream:
            stream.write(b'{"attempt":')
        with self.assertRaisesRegex(ValueError, "torn"):
            audit(self.root, self.root, partial=True, previous=self.prefix)

    def test_wrong_binary(self):
        (self.root / "lifecycle.elf").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "executable changed"):
            audit(self.root, self.root, partial=True, previous=self.prefix)
        (self.root / "knix").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "changed files"):
            audit(self.root, self.root, partial=True)

    def test_sampling(self):
        row = dict(metrics(8), sampler="local", launch_seconds=.2, spawn_seconds=.1,
                   waiting_seconds=.1, sampling_seconds=.15)
        batch_metrics(row)
        batch_metrics(dict(row, sampler_fallbacks=2))
        for key, value in (("sampler", "missing"), ("spawn_seconds", .3), ("sampling_seconds", .4),
                           ("waiting_seconds", -1), ("launch_seconds", True), ("sampler_fallbacks", 9)):
            with self.assertRaises(ValueError):
                batch_metrics(dict(row, **{key: value}))
        del row["waiting_seconds"]
        with self.assertRaises(ValueError):
            batch_metrics(row)

    def test_metrics(self):
        row = metrics(8)
        legacy = {k: v for k, v in row.items() if k not in ("stage", "writeback_seconds", "exit_seconds")}
        batch_metrics(legacy)
        for invalid in (dict(legacy, elapsed=16), dict(legacy, exit_seconds=.2),
                        dict(row, stage="controller_exit"), dict(row, exit_seconds=.6),
                        dict(row, elapsed=20, exit_seconds=16), dict(row, rss_sum=0),
                        dict(row, writeback_seconds=.4)):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                batch_metrics(invalid)


if __name__ == "__main__":
    unittest.main()
