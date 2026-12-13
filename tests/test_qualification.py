import unittest

from apps import CASES
from stability import endurance, matrix, resident
from qualification import applications, benchmarks, lifecycle, windows_profile, guest_profile


def rounds(windows):
    cases = [("Knix", name) for name in ("maps", "exit", "timeout", "quota")]
    if not windows:
        cases.insert(0, ("native", "maps"))
    return [dict(attempt=i, mode=mode, case=case, status="PASS", cleanup="passed",
                 exit=124 if case == "timeout" else 42, seconds=0.1, workers=[1, 2],
                 workers_checked=2 if windows or case != "maps" else 0)
            for i in range(1, 101) for mode, case in cases]


def group(start, windows=False):
    names = ["startup", "compute", "compute-mem", "compute-mem-16x",
             "syscall-micro", "read-blocks", "read-blocks-16x"]
    if not windows:
        names.append("read-stream")
    modes = ["knix"] if windows else ["native", "knix"]
    workloads = {name: {mode: dict(samples_ns=list(range(start, start + 31)),
                                   median_ns=start + 15, p95_ns=start + 29)
                        for mode in modes} for name in names}
    if windows:
        return dict(system="Windows", architecture="AMD64", warmup=2, sha="rc", workloads=workloads)
    return dict(system="Linux 6.8 x86_64", environment="bare-metal", pairs=31,
                warmup_pairs=5, workloads=workloads)


class QualificationTests(unittest.TestCase):
    def test_lifecycle(self):
        for windows in (True, False):
            rows = rounds(windows)
            self.assertEqual(lifecycle(rows, windows), 400 if windows else 500)
            with self.assertRaises(ValueError):
                lifecycle(rows[:-1], windows)
            for changes in [dict(attempt=1), dict(status="FAIL"), dict(cleanup="failed"),
                            dict(exit=0), dict(workers_checked=0), dict(seconds=float("nan"))]:
                with self.subTest(changes=changes), self.assertRaises(ValueError):
                    lifecycle(rows[:-1] + [dict(rows[-1], **changes)], windows)

    def test_stability(self):
        rows = [dict(width=n, status="PASS", workers=n, ready_seconds=.1, elapsed=.2, rss_sum=100)
                for n in (1, 8, 32, 64)]
        matrix(rows)
        with self.assertRaises(ValueError):
            matrix(rows[:-1])
        with self.assertRaises(ValueError):
            lifecycle(rounds(False), False, rounds=10000)
        samples = [dict(seconds=i, cycles=i * 100, controller=dict(pid=1, rss=100, handles=4),
                        worker=dict(pid=2, rss=100, handles=0)) for i in range(1, 31)]
        rows = samples + [dict(status="PASS", seconds=30)]
        self.assertEqual(resident(rows, 30), 3000)
        self.assertEqual(resident(samples[:10], 30, partial=True), 1000)
        self.assertEqual(lifecycle(rounds(False)[:7], False, partial=True), 7)
        with self.assertRaises(ValueError):
            lifecycle(rounds(False)[1:7], False, partial=True)
        with self.assertRaises(ValueError):
            resident(samples[1:10], 30, partial=True)
        for broken in (samples, rows[1:], rows[:-2] + rows[-1:], rows[:10] + rows[11:]):
            with self.assertRaises(ValueError):
                resident(broken, 30)
        for field, value in (("pid", 3), ("handles", 1), ("rss", 10**8)):
            broken = rows[:20] + [dict(s, worker=dict(s["worker"], **{field: value}))
                                  for s in samples[20:]] + rows[-1:]
            with self.assertRaises(ValueError):
                resident(broken, 30)

    def test_endurance(self):
        hashes = {"knix": "abc"}
        rows = [dict(minute=i, start=i*60, finish=i*60+1, status="PASS", workers=8,
                     width=8, ready_seconds=.5, elapsed=.8, rss_sum=100) for i in range(2)]
        rows.append(dict(status="PASS", minutes=1, sha256=hashes))
        endurance(rows, hashes, 1)
        endurance(rows[:1], hashes, 1, partial=True)
        with self.assertRaises(ValueError):
            endurance(rows[1:2], hashes, 1, partial=True)
        for broken in (rows[:-1], rows[::-1], [rows[0], dict(rows[1], finish=120), rows[2]]):
            with self.assertRaises(ValueError):
                endurance(broken, hashes, 1)
        with self.assertRaises(ValueError):
            endurance(rows, {}, 1)

    def test_linux(self):
        reports = [group(i) for i in range(1, 4)]
        self.assertEqual(benchmarks(reports, "linux-x64", "rc")["startup"], 17)
        with self.assertRaisesRegex(ValueError, "repeated"):
            benchmarks([reports[0]] * 3, "linux-x64", "rc")
        with self.assertRaisesRegex(ValueError, "environment"):
            benchmarks(reports, "linux-arm64", "rc")
        reports[0]["environment"] = "virtual-machine"
        with self.assertRaisesRegex(ValueError, "environment"):
            benchmarks(reports, "linux-x64", "rc")

    def test_windows(self):
        reports = [group(i, True) for i in range(1, 4)]
        self.assertEqual(benchmarks(reports, "windows-x64", "rc")["startup"], 17)
        with self.assertRaisesRegex(ValueError, "provenance"):
            benchmarks(reports, "windows-x64", "other")
        result = reports[1]["workloads"]["startup"]["knix"]
        result["p95_ns"] += 1
        with self.assertRaisesRegex(ValueError, "statistics"):
            benchmarks(reports, "windows-x64", "rc")
        result["samples_ns"].pop()
        with self.assertRaisesRegex(ValueError, "startup"):
            benchmarks(reports, "windows-x64", "rc")

    def test_hardware_profile(self):
        windows_profile(dict(hypervisor=False, cpu=["cpu"], firmware=[False]))
        for hypervisor, firmware in [(True, [False]), (None, [False]), (False, []),
                                     (False, [True]), (False, [None]), (False, [0])]:
            with self.subTest(hypervisor=hypervisor, firmware=firmware), self.assertRaises(ValueError):
                windows_profile(dict(hypervisor=hypervisor, cpu=["cpu"], firmware=firmware))

    def test_hyper_v(self):
        host = dict(hypervisor=True, model="Virtual Machine", cpu=["cpu"], firmware=[False])
        settings = dict(id="a", end_id="a", generation=2, expose_virtualization_extensions=False)
        guest_profile(host, settings)
        with self.assertRaises(ValueError):
            windows_profile(host)
        for override in [dict(end_id="b"), dict(expose_virtualization_extensions=True), dict(generation=1)]:
            with self.assertRaises(ValueError):
                guest_profile(host, dict(settings, **override))

    def test_apps(self):
        report = {name: {case: dict(status="PASS") for case in cases.split()}
                  for name, cases in CASES.items()}
        self.assertEqual(applications(report), 15)
        report["SQLite"]["sqlite3"]["status"] = "SKIP"
        with self.assertRaisesRegex(ValueError, "SQLite"):
            applications(report)
        del report["SQLite"]
        with self.assertRaisesRegex(ValueError, "coverage"):
            applications(report)


if __name__ == "__main__":
    unittest.main()
