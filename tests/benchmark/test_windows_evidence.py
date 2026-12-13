"""Exercise the recorded guest/host comparison and reject mixed evidence."""
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from audit_windows import review
import audit_phases


class WindowsEvidence(unittest.TestCase):
    def test_exit_attribution(self):
        from audit_windows_attribution import compare
        evidence = Path(__file__).resolve().parents[2] / "docs/evidence/ga-dev"
        phases = evidence / "windows-phases"
        inv_raw = (evidence / "ga-check/clean-1213/windows-x64/dependencies.json").read_bytes()
        fixture = json.loads((evidence / "ga-check/fixtures.json").read_bytes())["windows-x64"]["concurrent.elf"]
        host = json.loads((evidence / "provenance/host-windows-x64.json").read_bytes())
        direct = audit_phases.read(phases / "attribution-direct.jsonl")
        nested = audit_phases.read(phases / "attribution-nested.jsonl")
        result = compare(direct, nested, inv_raw, fixture, host)
        self.assertEqual(result, json.loads((phases / "attribution.json").read_bytes()))
        self.assertEqual((result["scope"], result["status"]), ("DIAGNOSTIC_ONLY", "FAIL"))
        causal = "external-6b3e074c3ffd2c24d69d79d1b0be1a19f02c2caa287fd63cdeb25f61e08a7c23"
        innocent = "external-4c872c134c1e27592ac86bf9d11e1d48633558e119fef2aff2bec1d66bf5cea1"
        self.assertEqual(result["causal_external_modules"], [causal])
        self.assertEqual(result["innocent_external_modules"], [innocent])
        d_ctrl = result["runs"]["direct"]["control"]
        d_batch = result["runs"]["direct"]["batch"]
        n_ctrl = result["runs"]["nested"]["control"]
        n_batch = result["runs"]["nested"]["batch"]
        self.assertEqual((d_ctrl["slow_over_1s"], d_ctrl["detach_read_attributed"][causal], d_ctrl["pipe_handles"]),
                         (3, 3, 3))
        self.assertEqual((d_batch["status"], d_batch["late"], d_batch["late_attributed"],
                          d_batch["sampled"], d_batch["detach_read_attributed"][causal], d_batch["pipe_handles"]),
                         ("FAIL", 16, 16, 22, 22, 22))
        self.assertEqual((n_ctrl["loaded_external"], n_ctrl["slow_over_1s"]), ({}, 0))
        self.assertEqual((n_batch["status"], n_batch["late"], n_batch["loaded_external"]),
                         ("PASS", 0, {innocent: 32}))
        # Negative controls: unsanitized module/frame, host hash mismatch, forged PASS, missing late stack, wrong control.
        tampered = audit_phases.read(phases / "attribution-direct.jsonl")
        tampered[1]["samples"][0]["loaded_external"]["raw_vendor.dll"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "unsanitized external module"):
            compare(tampered, nested, inv_raw, fixture, host)
        tampered = audit_phases.read(phases / "attribution-direct.jsonl")
        tampered[1]["samples"][0]["loaded_external"][causal] = "0" * 64
        with self.assertRaisesRegex(ValueError, "host snapshot"):
            compare(tampered, nested, inv_raw, fixture, host)
        tampered = audit_phases.read(phases / "attribution-direct.jsonl")
        tampered[1]["samples"][0]["exit_sample"]["frames"][2] = r"C:\vendor\raw.dll"
        with self.assertRaisesRegex(ValueError, "unsanitized stack frame"):
            compare(tampered, nested, inv_raw, fixture, host)
        tampered = audit_phases.read(phases / "attribution-direct.jsonl")
        del tampered[1]["samples"][0]["loaded_external"][causal]
        with self.assertRaisesRegex(ValueError, "not loaded"):
            compare(tampered, nested, inv_raw, fixture, host)
        tampered = audit_phases.read(phases / "attribution-direct.jsonl")
        tampered[2]["status"] = "PASS"
        with self.assertRaisesRegex(ValueError, "inconsistent batch verdict"):
            compare(tampered, nested, inv_raw, fixture, host)
        tampered = audit_phases.read(phases / "attribution-direct.jsonl")
        late_sample = next(s for s in tampered[2]["samples"] if s["exited"] > 15)
        late_sample["exit_sample"] = None
        with self.assertRaisesRegex(ValueError, "late sample missing exit stack"):
            compare(tampered, nested, inv_raw, fixture, host)
        tampered_nested = audit_phases.read(phases / "attribution-nested.jsonl")
        tampered_nested[0]["control"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "different control binary"):
            compare(direct, tampered_nested, inv_raw, fixture, host)

    def test_controller_overlap(self):
        from audit_overlap import compare, audit
        folder = Path(__file__).resolve().parents[2] / "docs/evidence/ga-dev/ga-check"
        fixture = json.loads((folder / "fixtures.json").read_bytes())["windows-x64"]["concurrent.elf"]
        folder = folder / "clean-1213/windows-x64"
        controller = json.loads((folder / "dependencies.json").read_bytes())["files"]["knix.exe"]["sha256"]
        result = compare(folder, controller, fixture)
        self.assertEqual(result, json.loads((folder / "overlap.json").read_bytes()))
        self.assertEqual(result["scope"], "DIAGNOSTIC_ONLY")
        for path, counts in (("direct", [1, 5, 5]), ("nested", [0, 0, 0])):
            groups = result["runs"][path]["groups"]
            for field in ("over_15_after_print", "over_15_kernel_lifetime"):
                self.assertEqual([r[field] for r in groups["version"]], counts)
                self.assertEqual([r[field] for r in groups["python"]], [0, 0, 0])
        rows = audit_phases.read(folder / "overlap-direct.jsonl")
        with self.assertRaisesRegex(ValueError, "incomplete"):
            audit(rows[:-1], rows[0])
        with self.assertRaisesRegex(ValueError, "mixed"):
            audit(rows, dict(rows[0], controller="0"*64))
        controls = rows[3]["controls"]
        for bad in (controls[:-1], [dict(controls[0], printed=1), *controls[1:]],
                    [dict(controls[0], exit=1), *controls[1:]],
                    [dict(controls[0], kernel_lifetime_ms=-1), *controls[1:]]):
            with self.assertRaises(ValueError):
                audit([*rows[:3], dict(rows[3], controls=bad), *rows[4:]], rows[0])

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        evidence = Path(__file__).resolve().parents[2] / "docs/evidence/ga-dev"
        self.vm = self.root / "windows-hyperv"
        shutil.copytree(evidence / self.vm.name, self.vm)
        for name in ("windows-kernel-times.jsonl", "windows-launch.events.jsonl", "rebuild.json",
                     "windows-host-revisit.json", "windows-host-revisit.events.jsonl"):
            shutil.copyfile(evidence / name, self.root / name)

    def test_thread_signals(self):
        data = Path(__file__).resolve().parents[2] / "docs/evidence/ga-dev/windows-phases"
        rows = audit_phases.read(data / "thread-direct.jsonl")
        inputs = rows[0]["controller"], rows[0]["fixture"]
        direct = audit_phases.thread_trace(rows, *inputs)
        self.assertEqual(direct["status"], "FAIL")
        last = direct["batches"][-1]
        self.assertEqual((last["late"], last["slow_threads"], last["threads"]), (16, 22, [5]))
        self.assertEqual(last["max_exit_gap_us"], 0)
        self.assertGreater(last["max_thread_wait"], 22)
        nested = audit_phases.thread_trace(audit_phases.read(data / "thread-nested.jsonl"), *inputs)
        self.assertEqual(nested["status"], "PASS")
        self.assertEqual(sum(b["width"] for b in nested["batches"]), 315)
        sample = rows[-1]["samples"][0]
        for name, replacement in (("thread_exit", 1), ("barrier_threads", 0),
                                  ("thread_after_relay", 0), ("process_after_thread", -1),
                                  ("exit_gap_us", 1), ("thread_cpu_us", -1)):
            original = sample[name]
            sample[name] = replacement
            with self.assertRaises(ValueError):
                audit_phases.thread_trace(rows, *inputs)
            sample[name] = original

    def test_barrier_peers(self):
        data = Path(__file__).resolve().parents[2] / "docs/evidence/ga-dev/windows-phases"
        rows = audit_phases.read(data / "thread-all-direct.jsonl")
        inputs = rows[0]["controller"], rows[0]["fixture"]
        result = audit_phases.thread_trace(rows, *inputs, all_threads=True)
        last = result["batches"][-1]
        self.assertEqual((result["status"], last["late"], last["late_with_peers"]), ("FAIL", 16, 16))
        self.assertGreater(last["min_last_peer_gap"], 14.8)
        others = rows[-1]["samples"][0]["other_threads"]
        last = others.pop()
        with self.assertRaisesRegex(ValueError, "missing barrier"):
            audit_phases.thread_trace(rows, *inputs, all_threads=True)
        others.append(last)
        last["exit_gap_us"] += 10
        with self.assertRaisesRegex(ValueError, "invalid other"):
            audit_phases.thread_trace(rows, *inputs, all_threads=True)

    def test_marker(self):
        from build_exit_probe import instrument, ORIGINAL, PROBE
        self.assertEqual(instrument(ORIGINAL), PROBE)
        self.assertEqual(PROBE.count("_Exit(code);"), 1)
        for text in ("", ORIGINAL + ORIGINAL):
            with self.assertRaises(ValueError):
                instrument(text)
        data = Path(__file__).resolve().parents[2] / "docs/evidence/ga-dev/windows-phases"
        rows = audit_phases.read(data / "marker-direct.jsonl")
        inputs = rows[0]["controller"], rows[0]["fixture"]
        result = audit_phases.marker_trace(rows, *inputs)
        last = result["batches"][-1]
        self.assertEqual((result["status"], last["late"]), ("FAIL", 16))
        self.assertLess(last["last_marker"], 0.604)
        self.assertGreater(last["min_late_marker_gap"], 14.84)
        sample = rows[-1]["samples"][0]
        for key in ("marker_to_exit_us", "marker_after_relay", "marker_from_creation_us"):
            old = sample[key]
            sample[key] = old + 100
            with self.assertRaisesRegex(ValueError, "invalid marker"):
                audit_phases.marker_trace(rows, *inputs)
            sample[key] = old

    def test_api_control(self):
        data = Path(__file__).resolve().parents[2] / "docs/evidence/ga-dev/windows-phases"
        rows = audit_phases.read(data / "api-direct.jsonl")
        medians = audit_phases.exit_api(rows, rows[0])
        self.assertGreater(min(medians.values()), 2e6)
        with self.assertRaisesRegex(ValueError, "mixed exit"):
            audit_phases.exit_api(rows, dict(rows[0], system="other"))
        with self.assertRaisesRegex(ValueError, "incomplete exit"):
            audit_phases.exit_api(rows[:-1], rows[0])
        for key, value in (("interval_us", -1), ("elapsed", 0), ("exit", 0)):
            with self.assertRaisesRegex(ValueError, "invalid exit"):
                audit_phases.exit_api([*rows[:-1], dict(rows[-1], **{key: value})], rows[0])

    def test_local_timeline(self):
        from audit_windows_timeline import align
        data = Path(__file__).resolve().parents[2] / "docs/evidence/ga-dev/windows-phases"
        rows = audit_phases.read(data / "deferred-direct.jsonl")
        inputs = rows[0]["controller"], rows[0]["fixture"]
        # Reconstruct synthetic origins for the previously archived relative durations.
        for batch, row in enumerate(rows[1:]):
            for index, s in enumerate(row["samples"]):
                pc = (batch + 1) * 10**10
                pe = pc + round(s["process_us"] * 10)
                marker = pc + round(s["marker_from_creation_us"] * 10)
                s["local_timeline"] = dict(pid=index+1, tid=index+101, process_start=pc,
                    process_end=pe, thread_start=pc+round(s["creation_gap_us"]*10),
                    thread_end=pe-round(s["exit_gap_us"]*10), marker=marker,
                    detach=marker+round(s["marker_to_detach_us"]*10),
                    qpc_start=1, qpc_end=1+s["interval_ticks"])
        t = rows[1]["samples"][0]["local_timeline"]
        a, b = t["marker"], t["detach"]
        first = dict(pid=1, tid=101, process_start=t["process_start"], start=a-10, end=a+25)
        last = dict(first, start=b-5, end=b)
        result = align(rows, *inputs, waits=[last, first])
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["observations"][0]["observed_wait_us"], 3)
        self.assertIsNone(result["observations"][1]["observed_wait_us"])
        for invalid in ([], [first, first], [dict(first, tid=999)], [dict(first, process_start=1)],
                        [dict(first, start=1)], [dict(first, extra="unexpected")]):
            with self.assertRaises(ValueError):
                align(rows, *inputs, waits=invalid)
        t["qpc_end"] += 1
        with self.assertRaisesRegex(ValueError, "timeline order"):
            align(rows, *inputs)
        archived = json.loads((data / "timeline-direct.json").read_bytes())
        self.assertEqual((archived["controller"], archived["fixture"]), inputs)
        self.assertEqual((archived["status"], archived["late"], len(archived["observations"])), ("FAIL", 16, 41))
        for sample in archived["observations"]:
            self.assertEqual(set(sample), {"batch", "index", "late", "interval_us", "events", "observed_wait_us"})
            self.assertIsNone(sample["observed_wait_us"])

    def test_deferred_exit(self):
        from build_exit_probe import instrument, ORIGINAL
        code = instrument(ORIGINAL, deferred=True)
        self.assertEqual(code.count("WriteFile("), 1)
        self.assertLess(code.index("QueryPerformanceCounter(&knix_interval.stop)"), code.index("WriteFile("))
        with self.assertRaises(ValueError):
            instrument(ORIGINAL, detach=True, deferred=True)
        data = Path(__file__).resolve().parents[2] / "docs/evidence/ga-dev/windows-phases"
        build = json.loads((data / "deferred-build.json").read_bytes())
        rows = audit_phases.read(data / "deferred-direct.jsonl")
        inputs = build["controller"], rows[0]["fixture"]
        result = audit_phases.deferred_trace(rows, *inputs)
        last = result["batches"][-1]
        self.assertEqual((result["status"], last["width"], last["late"]), ("FAIL", 32, 16))
        self.assertGreater(last["min_late_interval"], 14.75)
        self.assertLess(last["max_clock_delta_us"], 1)
        self.assertEqual(last["max_interval_cpu_us"], 0)
        sample = rows[-1]["samples"][0]
        for field, value in (("interval_ticks", sample["interval_ticks"] + result["frequency_hz"]),
                             ("frequency_hz", 0), ("kernel_ticks", -1), ("user_ticks", 10**12)):
            old = sample[field]
            sample[field] = value
            with self.assertRaises(ValueError):
                audit_phases.deferred_trace(rows, *inputs)
            sample[field] = old
        nested = audit_phases.deferred_trace(audit_phases.read(data / "deferred-nested.jsonl"), *inputs)
        self.assertEqual(nested["status"], "PASS")
        self.assertEqual(sum(b["width"] for b in nested["batches"]), 315)

    def test_paired_exit(self):
        from build_exit_probe import instrument, ORIGINAL
        code = instrument(ORIGINAL, detach=True)
        self.assertEqual(code.count("_Exit(code);"), 1)
        self.assertEqual(code.count("WriteFile("), 2)
        self.assertIn("DLL_PROCESS_DETACH", code)
        with self.assertRaises(ValueError):
            instrument(ORIGINAL * 2, detach=True)
        data = Path(__file__).resolve().parents[2] / "docs/evidence/ga-dev/windows-phases"
        rows = audit_phases.read(data / "paired-direct.jsonl")
        inputs = rows[0]["controller"], rows[0]["fixture"]
        result = audit_phases.paired_trace(rows, *inputs)
        self.assertEqual(result["status"], "FAIL")
        self.assertGreater(result["batches"][-1]["min_late_before_detach"], 14)
        initial = audit_phases.paired_trace(audit_phases.read(data / "paired-initial.jsonl"),
                                            *inputs, immediate=True)
        last = initial["batches"][-1]
        self.assertEqual((initial["status"], last["width"], last["late"]), ("FAIL", 32, 16))
        self.assertGreater(last["min_late_before_detach"], 14.6)
        self.assertLess(last["max_after_detach_us"], 226)
        overlap = audit_phases.read(data / "paired-overlap.jsonl")
        self.assertEqual(audit_phases.paired_trace(overlap, *inputs)["status"], "FAIL")
        overlap[-1]["failure_seconds"] -= 1
        with self.assertRaisesRegex(ValueError, "invalid descendant"):
            audit_phases.paired_trace(overlap, *inputs)
        sample = rows[-1]["samples"][0]
        for key in ("marker_to_detach_us", "detach_to_exit_us"):
            old = sample[key]
            sample[key] = old + 10
            with self.assertRaisesRegex(ValueError, "invalid detach"):
                audit_phases.paired_trace(rows, *inputs)
            sample[key] = old
        sample["other_threads"][0]["signal_lag"] = -1
        with self.assertRaisesRegex(ValueError, "invalid peer"):
            audit_phases.paired_trace(rows, *inputs)
        nested = audit_phases.paired_trace(audit_phases.read(data / "paired-nested.jsonl"), *inputs)
        self.assertEqual(nested["status"], "PASS")
        self.assertEqual(sum(b["width"] for b in nested["batches"]), 315)

    def test_live_thread_state(self):
        directory = Path(__file__).resolve().parents[2] / "docs/evidence/ga-dev/windows-phases"
        rows = audit_phases.read(directory / "states-direct.jsonl")
        inputs = rows[0]["controller"], rows[0]["fixture"]
        result = audit_phases.state_trace(rows, *inputs)
        self.assertEqual(result["status"], "FAIL")
        last = result["batches"][-1]
        self.assertEqual(last["counts"], [22, 22, 14])
        self.assertEqual(last["observed"], [(1, "Wait", "Executive")])
        self.assertEqual((last["late"], last["late_observed"], last["after_deadline"]), (16, 16, 14))
        event = next(s["states"][0] for s in rows[-1]["samples"] if s["states"])
        for key, value in (("start", .1), ("end", 500), ("threads", 0), ("reason", "-"), ("pid", 1)):
            before = event.copy()
            event[key] = value
            with self.assertRaisesRegex(ValueError, "live|snapshot"):
                audit_phases.state_trace(rows, *inputs)
            event.clear()
            event.update(before)
        control = audit_phases.state_trace(audit_phases.read(directory / "states-nested.jsonl"), *inputs)
        self.assertEqual(control["status"], "PASS")
        self.assertEqual(sum(b["width"] for b in control["batches"]), 315)

    def test_phases(self):
        evidence = Path(__file__).resolve().parents[2] / "docs/evidence/ga-dev"
        summary = audit_phases.review(evidence)
        for version, late in (("baseline", 16), ("candidate", 11)):
            host = summary["host"][version]
            self.assertEqual(host["status"], "FAIL")
            self.assertEqual(host["batches"][-1]["late"], late)
            self.assertLess(host["batches"][-1]["relay"], 1)
            self.assertEqual(summary["guest"][version]["status"], "PASS")
        self.assertEqual([r["late"] for r in summary["host"]["burst"][-3:]], [2, 5, 0])
        self.assertTrue(all(r["late"] == 0 for r in summary["guest"]["burst"]))
        host = summary["host"]
        self.assertEqual(host["cmd-dev-repeat"]["status"], "FAIL")
        self.assertEqual(host["nested-dev"]["status"], "PASS")
        self.assertEqual(host["trace-nested"]["status"], "PASS")
        self.assertEqual(sum(b["width"] for b in host["trace-nested"]["batches"]), 315)
        self.assertEqual(len(host["contexts"]), 8)
        self.assertEqual([host[k]["status"] for k in ("ps-dev", "ps-rc")], ["PASS", "PASS"])
        self.assertEqual(host["threads"]["cmd"]["thread_counts"], [1])
        self.assertEqual(host["waits"], dict(samples=85, states=[("Wait", "Executive")]))

    def test_concurrent_exit_trace(self):
        directory = Path(__file__).resolve().parents[2] / "docs/evidence/ga-dev/windows-phases"
        rows = audit_phases.read(directory / "trace.jsonl")
        args = rows, rows[0]["controller"], rows[0]["fixture"]
        result = audit_phases.exit_trace(*args)
        self.assertEqual(result["status"], "FAIL")
        last = result["batches"][-1]
        self.assertEqual((last["blocked"], last["raced"], last["late"]), ([22, 13], 1, 16))
        for field, value in (("kernel_lifetime_ms", 1), ("cpu_ms", -1), ("waits", []),
                             ("end", 999), ("nodes", []), ("signaled", True)):
            rows = audit_phases.read(directory / "trace.jsonl")
            slow = max(rows[-1]["samples"], key=lambda s: s["exited"])
            target = slow if field in slow else slow["waits"][-1]
            target[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                audit_phases.exit_trace(rows, *args[1:])

    def test_wait_chain_control(self):
        directory = Path(__file__).resolve().parents[2] / "docs/evidence/ga-dev/windows-phases"
        rows = audit_phases.read(directory / "chain.jsonl")
        controls = audit_phases.read(directory / "context-first.jsonl")[0]
        args = rows, controls["sha256"], controls["system"]
        self.assertEqual(audit_phases.chains(*args), dict(wait=3, c=9, knix=9))
        rows[1]["samples"][0]["nodes"] = [[8, 3]]
        with self.assertRaisesRegex(ValueError, "unexpected wait chain"):
            audit_phases.chains(*args)

    def test_delayed_barrier(self):
        path = Path(__file__).resolve().parents[2] / "docs/evidence/ga-dev/windows-phases/hold.jsonl"
        rows = audit_phases.read(path)
        args = rows, rows[0]["controller"], rows[0]["fixture"]
        self.assertEqual(len(audit_phases.phases(*args, holds=True)["batches"]), 9)
        with self.assertRaisesRegex(ValueError, "unexpected barrier delay"):
            audit_phases.phases(*args)
        for key, value in (("hold", 1), ("delay", 2.99), ("delay", 100)):
            with self.subTest(key=key, value=value), self.assertRaisesRegex(ValueError, "invalid barrier"):
                changed = list(rows)
                changed[3] = dict(rows[3], **{key: value})
                audit_phases.phases(changed, *args[1:], holds=True)

    def test_depth_pairs(self):
        evidence = Path(__file__).resolve().parents[2] / "docs/evidence/ga-dev/windows-phases"
        reference = audit_phases.read(evidence / "context-first.jsonl")[0]
        for field, value in (("skew", .1), ("exit", 0), ("program", "knix"), ("first", -1)):
            rows = audit_phases.read(evidence / "depth.jsonl")
            target = rows[1] if field == "skew" else rows[1]["inner"]
            target[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                audit_phases.depth(rows, reference)

    def test_full_study_preserves_early_failure(self):
        from windows_matrix import summarize
        directory = Path(__file__).resolve().parents[2] / "docs/evidence/ga-dev/ga-check/windows-x64"
        rows = audit_phases.read(directory / "nested3.jsonl")
        rows[0]["study_all"] = True
        args = rows[0]["controller"], rows[0]["fixture"]
        rows[3] = audit_phases.read(directory / "direct3.jsonl")[-1]
        rows[3]["late_verified"] = 32
        result = summarize(rows, *args)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["widths"]["32"]["failed_batches"], 1)
        self.assertEqual(result["widths"]["32"]["late_exits"], 15)
        with self.assertRaisesRegex(ValueError, "truncated matrix"):
            summarize(rows[:4], *args)
        rows[3]["late_verified"] -= 1
        with self.assertRaisesRegex(ValueError, "unverified late cleanup"):
            summarize(rows, *args)
        del rows[0]["study_all"]
        with self.assertRaises(ValueError):
            audit_phases.phases(rows, *args)

    def test_release_span(self):
        path = Path(__file__).resolve().parents[2] / "docs/evidence/ga-dev/windows-phases/ps-dev.jsonl"
        rows = audit_phases.read(path)
        batch = rows[4]
        span = batch["elapsed"] - batch["ready_seconds"] - batch["exit_seconds"]
        batch["release_seconds"] = span
        batch["samples"][0]["relay"] = -span / 2
        audit_phases.phases(rows, rows[0]["controller"], rows[0]["fixture"])
        batch["samples"][0]["relay"] = -span - .001
        with self.assertRaisesRegex(ValueError, "invalid timestamps"):
            audit_phases.phases(rows, rows[0]["controller"], rows[0]["fixture"])

    def test_phase_tampering(self):
        evidence = Path(__file__).resolve().parents[2] / "docs/evidence/ga-dev/windows-phases"
        for key, value in (("output_ok", False), ("relay", 45), ("exit", 0)):
            rows = audit_phases.read(evidence / "phases-dev.jsonl")
            rows[-1]["samples"][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                audit_phases.phases(rows, rows[0]["controller"], rows[0]["fixture"])
        rows = audit_phases.read(evidence / "phases-rc.jsonl")
        with self.assertRaisesRegex(ValueError, "truncated matrix"):
            audit_phases.phases(rows[:-1], rows[0]["controller"], rows[0]["fixture"])
        rows[-1].update(status="PASS", stage="complete", exit_seconds=14, elapsed=rows[-1]["ready_seconds"] + 14.1)
        with self.assertRaisesRegex(ValueError, "invalid pass"):
            audit_phases.phases(rows, rows[0]["controller"], rows[0]["fixture"])

    def test_distinct_results(self):
        result = review(self.root)
        self.assertEqual(result["host_revisit"], "PASS")
        self.assertEqual((result["host"], result["guest"]), ("FAIL", "PASS"))

    def test_nested(self):
        path = self.vm / "host.json"
        path.write_text(json.dumps(dict(json.loads(path.read_bytes()), nested=True)))
        with self.assertRaisesRegex(ValueError, "identity"):
            review(self.root)

    def test_journal(self):
        path = self.vm / "launch.events.jsonl"
        lines = path.read_text().splitlines()
        lines[20] = json.dumps(dict(json.loads(lines[20]), elapsed_ns=42))
        path.write_text("\n".join(lines))
        with self.assertRaisesRegex(ValueError, "journal"):
            review(self.root)

    def test_timing(self):
        path = self.vm / "timing.jsonl"
        lines = path.read_text().splitlines()
        header = json.loads(lines[0])
        header["sha256"]["msvc"] = "0" * 64
        path.write_text("\n".join([json.dumps(header), *lines[1:]]))
        with self.assertRaisesRegex(ValueError, "control binaries"):
            review(self.root)

    def test_cleanup(self):
        path = self.vm / "controller.json"
        path.write_text(json.dumps(dict(json.loads(path.read_bytes()), exclusive_reopen=False)))
        with self.assertRaisesRegex(ValueError, "controller cleanup"):
            review(self.root)


if __name__ == "__main__":
    unittest.main()
