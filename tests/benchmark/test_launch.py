"""Regression cases for wrong percentiles, missing batches and partial journals."""
import unittest
import json
from pathlib import Path

import audit_workspace
import writev

from audit_events import audit
from audit_launch import compare, repeat_ratios
from launch import percentiles, summarize


def events():
    names = ["baseline", "candidate"]
    yield dict(controllers={"baseline": "a"*64, "candidate": "b"*64})
    for pair in range(106):
        for name in (names if pair % 2 == 0 else reversed(names)):
            yield dict(pair=pair, name=name, warmup=pair < 5, elapsed_ns=pair+1)
    for repeat in range(3):
        for i, width in enumerate((1, 8, 32, 64)):
            for name in (names if (repeat+i) % 2 == 0 else reversed(names)):
                yield dict(name=name, width=width, workers=width, repeat=repeat,
                           stage="complete", ready_seconds=.1, writeback_seconds=.1,
                           exit_seconds=.2, elapsed=.31, rss_sum=100)


class LaunchTests(unittest.TestCase):
    def test_ranks(self):
        self.assertEqual(percentiles(range(1, 102)), dict(p50_ns=51, p95_ns=96, p99_ns=100))
        with self.assertRaises(ValueError):
            percentiles(range(1, 101))

    def test_terminal(self):
        rows = list(events())
        ok = audit(rows)
        self.assertEqual((ok["status"], ok["launches"], ok["completed_batches"]), ("PASS", 212, 24))
        for n in (1, 10, 212, 213, 236):
            self.assertEqual(audit(rows[:n])["status"], "INCOMPLETE")
        self.assertNotIn("short_jobs", audit(rows[:212]))
        rows[-1].update(error="TimeoutExpired", stage="controller_exit")
        failure = audit(rows)
        self.assertEqual(failure["status"], "FAIL")
        self.assertEqual(failure["short_jobs"]["candidate"]["p99_ns"], 105)
        with self.assertRaises(ValueError):
            audit(rows + [rows[-1]])

    def test_invalid(self):
        for index, field in [(1, dict(warmup=False)), (2, dict(name="baseline")),
                             (213, dict(width=32)), (-1, dict(exit_seconds=20)),
                             (-1, dict(writeback_seconds=float("nan")))]:
            rows = list(events())
            rows[index].update(field)
            with self.assertRaises(ValueError):
                audit(rows)

    def test_table_timings(self):
        data = Path(__file__).resolve().parents[2] / "docs/evidence/ga-dev"
        for name, arch, fixture in (
                ("linux-x64", "x86_64", "9c02f55ec5f153b43d70978e59650f615e5df6af9a81715e9b1d2a9f21403fc6"),
                ("linux-arm64", "aarch64", "bf5255a38353a75c2f4f9042e65037875d5182e1b1890d722170cc721e7ae28e")):
            packages = {}
            for role, folder in (("previous", "provenance"), ("current", "writev")):
                record = json.loads((data / folder / (name + ".json")).read_bytes())
                packages[role] = dict(zip=record["zip_sha256"], controller=record["files"]["knix"]["sha256"])
            rows = [json.loads(line) for line in (data / "writev" / name / "writev.jsonl").read_bytes().splitlines()]
            header = dict(arch=arch, fixture=fixture, calls=512, packages=packages)
            stats = writev.audit(rows, header)
            self.assertEqual(set(stats), {1, 8, 1024})
            with self.assertRaises(ValueError):
                writev.audit(rows[:-1], header)
            rows[1], rows[2] = rows[2], rows[1]
            with self.assertRaises(ValueError):
                writev.audit(rows, header)

    def test_writev_workspace(self):
        root = Path(__file__).resolve().parents[2] / "docs/evidence/ga-dev/writev/linux-x64"
        for name, audit_fn in (("workspace", audit_workspace.audit),
                               ("workspace-repeat64", audit_workspace.repeat64)):
            events = [json.loads(line) for line in (root / (name + ".jsonl")).read_bytes().splitlines()]
            audit_fn(events, writev=True)
            with self.assertRaises(ValueError):
                audit_fn(events)

    def test_workspace_performance(self):
        root = Path(__file__).resolve().parents[2] / "docs/evidence/ga-dev/workspace/linux-x64"
        events = [json.loads(line) for line in (root / "workspace-perf.jsonl").read_bytes().splitlines()]
        report = audit_workspace.audit(events)
        self.assertEqual(len(report["groups"]), 3)
        summary = report["summary"]
        audit_workspace.limits(summary, None, None)
        with self.assertRaisesRegex(ValueError, "P99"):
            audit_workspace.limits(summary, .001, None)
        with self.assertRaisesRegex(ValueError, "throughput"):
            audit_workspace.limits(summary, None, 1e9)
        for index, change in ((0, dict(fixture="0"*64)), (1, dict(warmup=False)), (2, dict(exit=42)),
                              (3, dict(output_ok=False)), (319, dict(mode="exclusive")),
                              (-2, dict(exit_seconds=16)), (-1, dict(status="FAIL"))):
            altered = events.copy()
            altered[index] = dict(events[index], **change)
            with self.subTest(index=index), self.assertRaises(ValueError):
                audit_workspace.audit(altered)
        with self.assertRaises(ValueError):
            audit_workspace.audit(events[:-1])

    def test_workspace_repeats(self):
        root = Path(__file__).resolve().parents[2] / "docs/evidence/ga-dev/workspace/linux-x64"
        rows = [json.loads(line) for line in (root / "workspace-repeat64.jsonl").read_bytes().splitlines()]
        result = audit_workspace.repeat64(rows)
        self.assertEqual(len(result), 3)
        self.assertTrue(all(v["pairs"] == 20 for v in result.values()))
        with self.assertRaises(ValueError):
            audit_workspace.repeat64(rows[:-1])
        rows[3].pop("workspace")
        with self.assertRaisesRegex(ValueError, "repeat batch"):
            audit_workspace.repeat64(rows)

    def test_comparison(self):
        keys = ["baseline", "candidate"]
        rows = {k: dict(launch_ns=list(range(i+1, i+102)), controller=k,
                        live=[r for r in list(events())[213:] if r["name"] == k])
                for i, k in enumerate(keys)}
        report = dict(sample="x", system="test", arch="test", fixture="z", warmup=5,
                      summary=summarize(rows), results=rows)
        self.assertEqual(compare([report])["candidate"]["jobs_sec_64"], 64/.31)
        with self.assertRaises(ValueError):
            compare([report, report])
        report["summary"]["baseline"]["p99_ns"] += 1
        with self.assertRaises(ValueError):
            compare([report])
        with self.assertRaises(ValueError):
            repeat_ratios([])


if __name__ == "__main__":
    unittest.main()
