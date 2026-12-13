"""Validate controller relay timing, including late success after a failed deadline."""
import argparse
import hashlib
import json
import math
from pathlib import Path
from statistics import median


def read(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def check(value, reason):
    if not value:
        raise ValueError(reason)


def exit_api(rows, header):
    identity, *data = rows
    check(identity == header, "mixed exit controls")
    schedule = ["crt", "api", "api", "crt"] * 3
    check([row["mode"] for row in data] == schedule, "incomplete exit comparison")
    for row in data:
        check(row["exit"] == 42 and 0 <= row["interval_us"] <= row["elapsed"] * 1e6 < math.inf,
              "invalid exit observation")
    return {mode: median(row["interval_us"] for row in data if row["mode"] == mode)
            for mode in ("crt", "api")}


def phases(rows, controller, fixture, *, holds=False):
    header, *batches = rows
    check(header["controller"] == controller and header["fixture"] == fixture, "wrong inputs")
    check(header["rounds"] == 3 and header["system"].startswith("Windows-"), "wrong protocol")
    study = header.get("study_all", False)
    check(type(study) is bool and not (study and holds), "inconsistent study protocol")
    schedule = [0, 1, 3, 1, 3, 0, 3, 0, 1]
    widths = [1] * len(schedule) if holds else [1, 8, 32, 64] * header["rounds"]
    return audit_batches(batches, widths, study, schedule if holds else None)


def audit_batches(batches, widths, study, holds=None):
    check(0 < len(batches) <= len(widths), "missing batches")
    summary = []
    for i, row in enumerate(batches):
        samples = row["samples"]
        width = widths[i]
        if holds is not None:
            check(row["hold"] == holds[i] <= row["delay"] <= row["ready_seconds"] < math.inf,
                  "invalid barrier delay")
        else:
            check("hold" not in row and "delay" not in row, "unexpected barrier delay")
        check(len(samples) == row["width"] == width and row["workers"] >= width, "incomplete batch")
        # The first worker can finish while the last go file is being
        # created. Samples are relative to the *end* of that interval.
        release = row["elapsed"] - row["ready_seconds"] - row["exit_seconds"] if row["status"] == "PASS" else 0
        if "release_seconds" in row:
            if row["status"] == "PASS":
                check(abs(release - row["release_seconds"]) < 1e-6, "release mismatch")
            release = row["release_seconds"]
        check(0 <= release < math.inf, "bad release span")
        for s in samples:
            check(s["output_ok"] is True and s["exit"] == 42, "invalid output")
            check(0 < s["writeback"] <= row["writeback_seconds"] <= 15
                  and -release <= s["relay"] <= s["exited"] < math.inf, "invalid timestamps")
        late = sum(s["exited"] > 15 for s in samples)
        end = max(s["exited"] for s in samples)
        if row["status"] == "PASS":
            check(row["stage"] == "complete" and end <= row["exit_seconds"] <= 15
                  and row["writeback_seconds"] <= row["exit_seconds"], "invalid pass")
        elif row["stage"] == "descendants":
            check(row["status"] == "FAIL" and i == len(batches)-1 and row["error"] == "RuntimeError"
                  and row["result_files"] == width and row["controllers_alive"] == 0
                  and row["forced_cleanup"] == 0 and row["descendants_alive"] == 0
                  and end <= row["exit_seconds"] <= 15 and row["writeback_seconds"] <= row["exit_seconds"]
                  and row["failure_seconds"] >= row["ready_seconds"] + release + row["exit_seconds"] + 5
                  and row["cleanup_seconds"] >= row["failure_seconds"], "invalid descendant failure")
        else:
            if study:
                check(row.get("late_verified") == width and "observation_error" not in row
                      and row["failure_seconds"] >= row["ready_seconds"] + release + 15
                      and row["cleanup_seconds"] >= row["ready_seconds"] + release + end,
                      "unverified late cleanup")
            check(row["status"] == "FAIL" and (study or i == len(batches)-1) and row["stage"] == "controller_exit"
                  and row["error"] == "TimeoutError" and row["result_files"] == width
                  and row["descendants_alive"] == row["forced_cleanup"] == 0
                  and 0 < row["controllers_alive"] <= late
                  and row["failure_seconds"] >= row["ready_seconds"] + 15
                  and row["cleanup_seconds"] >= row["failure_seconds"], "invalid timeout")
        summary.append(dict(width=width, writeback=row["writeback_seconds"],
                            relay=max(s["relay"] for s in samples), exited=end, late=late,
                            median_after_relay=median(s["exited"]-s["relay"] for s in samples)))
    check(len(batches) == len(widths) or (not study and batches[-1]["status"] == "FAIL"), "truncated matrix")
    status = "FAIL" if any(row["status"] == "FAIL" for row in batches) else "PASS"
    return dict(status=status, batches=summary)


def burst(rows, reference, system):
    header, *batches = rows
    labels = ("c", "knix", "python")
    check(header["system"] == system and header["sha256"] == {k: reference[k] for k in labels},
          "changed burst inputs")
    check(len(batches) == 9, "truncated burst")
    summary = []
    for row, (width, label) in zip(batches, [(n, k) for n in (1, 8, 32) for k in labels]):
        samples = row["samples"]
        check(row["width"] == len(samples) == width, "burst width")
        delays = []
        for s in samples:
            check(s["program"] == label and s["mode"] == "inherit", "burst program")
            check(0 <= s["start"] < math.inf and 0 <= s["spawn_ms"] <= s["first_ms"] <= s["stdout_eof_ms"] < math.inf
                  and s["spawn_ms"] <= s["stderr_eof_ms"] < math.inf
                  and s["spawn_ms"] <= s["signaled_ms"] < math.inf
                  and 0 <= s["kernel_lifetime_ms"] < math.inf and 0 <= s["cpu_ms"] < math.inf,
                  "burst timing")
            delays.append(s["signaled_ms"] - s["first_ms"])
        summary.append(dict(program=label, width=width, max_ms=max(delays),
                            median_ms=median(delays), late=sum(d > 15000 for d in delays)))
    return summary


def threads(rows, reference, system):
    header, *runs = rows
    check(header["system"] == system and header["psutil"] == "7.2.2"
          and header["sha256"] == {k: reference[k] for k in ("c", "knix")}, "wrong thread controls")
    check([r["program"] for r in runs] == ["c", "knix", "knix", "c", "c", "knix"], "missing thread run")
    observed = []
    for run in runs:
        check(run["exit"] == (42 if run["program"] == "c" else 0)
              and 0 < run["elapsed"] < math.inf, "invalid control")
        last = 0
        for sample in run["samples"]:
            check(last < sample["seconds"] <= run["elapsed"], "invalid sample")
            last = sample["seconds"]
            if sample["signaled"] is False:
                check(sample["threads"] == sample["reported_threads"] > 0, "invalid thread count")
                observed.append(sample["threads"])
    return dict(min_ms=min(r["elapsed"] for r in runs)*1000, max_ms=max(r["elapsed"] for r in runs)*1000,
                observations=len(observed), thread_counts=sorted(set(observed)))


def contexts(directory, controls, system):
    summary = {}
    identity = None
    protocol = [("inherit", "c"), ("inherit", "knix"), ("fixed", "knix"), ("fixed", "c"),
                ("file", "c"), ("file", "knix"), ("inherit", "knix"), ("inherit", "c")]
    for name in ("direct", "ps", "files", "nested", "plain", "first", "inner", "last"):
        header, *samples = read(directory / f"context-{name}.jsonl")
        expected = "powershell.exe" if name in ("ps", "plain") else "cmd.exe"
        check(header["parent"].lower() == expected and header["system"] == system
              and header["sha256"] == controls, "launcher identity")
        check(header["streams"] == ([2, 1, 1] if name == "files" else [3, 3, 3]), "launcher handles")
        current = (header["cwd"], header["fixed"])
        if identity is None:
            identity = current
        check(current == identity, "launcher input mismatch")
        check([(r["mode"], r["program"]) for r in samples] == protocol, "incomplete launcher protocol")
        for sample in samples:
            check(sample["exit"] == (42 if sample["program"] == "c" else 0)
                  and 0 < sample["first"] < math.inf and 0 <= sample["after_output"] < math.inf,
                  "launcher sample")
        times = [r["after_output"] * 1000 for r in samples]
        summary[name] = dict(min_ms=min(times), median_ms=median(times), max_ms=max(times))
    return summary


def depth(rows, reference):
    header, *pairs = rows
    check(header == {key: reference[key] for key in ("system", "cwd", "fixed", "sha256")},
          "paired launcher identity")
    order = ["c", "knix", "knix", "c", "c", "knix"]
    check(len(pairs) == len(order), "missing pair")
    for row, label in zip(pairs, order):
        check(abs(row["skew"]) <= .01, "launches not paired within 10 ms")
        for side in ("outer", "inner"):
            sample = row[side]
            check(sample["program"] == label and sample["exit"] == (42 if label == "c" else 0)
                  and 0 < sample["first"] < math.inf and 0 <= sample["after_output"] < math.inf,
                  "invalid paired control")
    result = {"max_skew_ms": max(abs(row["skew"]) for row in pairs)*1000}
    for side in ("outer", "inner"):
        result[side] = {label: median(row[side]["after_output"] for row in pairs
                                      if row[side]["program"] == label)*1000 for label in ("c", "knix")}
    return result


def chains(rows, controls, system):
    header, *runs = rows
    expected = {"wait": controls["python"], "knix": controls["knix"], "c": controls["c"]}
    check(header == dict(system=system, sha256=expected), "wrong wait chain controls")
    check([r["program"] for r in runs] == ["wait", "c", "knix", "knix", "c", "c", "knix"],
          "missing wait chain run")
    counts = {}
    for run in runs:
        label = run["program"]
        check(run["exit"] == (42 if label == "c" else 0) and len(run["samples"]) == 3,
              "invalid wait chain run")
        previous = 0
        for sample in run["samples"]:
            check(previous < sample["seconds"] < run["elapsed"] < math.inf, "invalid wait timing")
            previous = sample["seconds"]
            # WCT thread, thread wait, thread. The first run is a known dependency.
            nodes = [[8, 3], [6, 6], [8, 3]] if label == "wait" else [[8, 3]]
            check(sample.get("cycle") is False and sample.get("nodes") == nodes and "error" not in sample,
                  "unexpected wait chain")
            counts[label] = counts.get(label, 0) + 1
    return counts


def exit_trace(rows, controller, fixture):
    result = phases(rows, controller, fixture)
    for batch, summary in zip(rows[1:], result["batches"]):
        blocked, raced = [0, 0], 0
        cpu, life = [], []
        for sample in batch["samples"]:
            duration = sample["exited"] - sample["relay"]
            elapsed = sample["kernel_lifetime_ms"]
            check(0 <= sample["cpu_ms"] < math.inf and max(0, duration*1000 - 50) < elapsed < math.inf,
                  "invalid process times")
            cpu.append(sample["cpu_ms"])
            life.append(elapsed)
            waits = sample["waits"]
            check(int(duration >= 2) + int(duration >= 16) <= len(waits) <= 2,
                  "missing process observation")
            previous = 0
            for i, wait in enumerate(waits):
                check(max(previous, (.75, 15.1)[i] - .02) <= wait["start"] <= wait["end"] < math.inf,
                      "invalid observation time")
                previous = wait["end"]
                if wait["signaled"] is True:
                    check(wait["start"] <= duration <= wait["end"] and wait["threads"] == 0
                          and "nodes" not in wait and "error" not in wait, "invalid exit race")
                    raced += 1
                else:
                    check(wait["signaled"] is False and wait["end"] <= duration and wait["threads"] == 1
                          and wait["cycle"] is False and wait["nodes"] == [[8, 3]]
                          and "error" not in wait, "invalid blocking observation")
                    blocked[i] += 1
        summary.update(blocked=blocked, raced=raced, max_cpu_ms=max(cpu), max_lifetime_ms=max(life))
    return result


def spacing(batch):
    # Report the whole slow group, including controllers inside the 15 s deadline.
    times = sorted(s["exited"] for s in batch["samples"] if s["exited"] > 1)
    check(batch["width"] == 32 and len(times) >= 3, "missing slow group")
    return dict(count=len(times), first=times[0], last=times[-1],
                median_two_apart=median(b-a for a, b in zip(times, times[2:])))


def thread_trace(rows, controller, fixture, *, all_threads=False):
    result = phases(rows, controller, fixture)
    for summary, row in zip(result["batches"], rows[1:]):
        samples = row["samples"]
        for s in samples:
            check(type(s["barrier_threads"]) is int and s["barrier_threads"] > 0, "no threads")
            check(s["thread_exit"] == s["exit"], "different thread exit")
            wait, tail = s["thread_after_relay"], s["process_after_thread"]
            check(wait >= 0 and tail >= 0 and abs(wait+tail-(s["exited"]-s["relay"])) < 1e-6,
                  "invalid signal order")
            check(0 <= s["thread_cpu_us"] <= s["process_cpu_us"] < math.inf, "invalid CPU time")
            check(0 < s["thread_us"] <= s["process_us"] < math.inf and s["creation_gap_us"] >= 0
                  and s["exit_gap_us"] >= 0 and abs(s["process_us"] - s["thread_us"]
                  - s["creation_gap_us"] - s["exit_gap_us"]) < 0.01, "invalid kernel lifetime")
            if all_threads:
                others = s["other_threads"]
                check(len(others) == s["barrier_threads"] - 1, "missing barrier threads")
                previous = s["creation_gap_us"]
                for t in others:
                    check(previous <= t["creation_gap_us"] and 0 <= t["cpu_us"] <= s["process_cpu_us"]
                          and 0 <= t["exit_gap_us"] and 0 < t["thread_us"] <= s["process_us"]
                          and abs(s["process_us"] - t["thread_us"] - t["creation_gap_us"]
                                  - t["exit_gap_us"]) < 0.01, "invalid other thread times")
                    previous = t["creation_gap_us"]
        if all_threads:
            gaps = [min(t["exit_gap_us"] for t in s["other_threads"]) / 1e6 for s in samples
                    if s["other_threads"] and s["exited"] > 15]
            summary.update(late_with_peers=len(gaps), min_last_peer_gap=min(gaps, default=None))
        summary.update(threads=sorted({s["barrier_threads"] for s in samples}),
                       slow_threads=sum(s["thread_after_relay"] > 1 for s in samples),
                       max_thread_wait=max(s["thread_after_relay"] for s in samples),
                       max_exit_gap_us=max(s["exit_gap_us"] for s in samples),
                       max_signal_gap=max(s["process_after_thread"] for s in samples))
    return result


def marker_trace(rows, controller, fixture):
    result = thread_trace(rows, controller, fixture, all_threads=True)
    for summary, row in zip(result["batches"], rows[1:]):
        samples = row["samples"]
        for s in samples:
            check(0 <= s["marker_after_relay"] <= s["thread_after_relay"], "invalid marker order")
            check(s["marker_from_creation_us"] >= s["creation_gap_us"]
                  and s["marker_to_exit_us"] >= s["exit_gap_us"]
                  and abs(s["marker_from_creation_us"] + s["marker_to_exit_us"] - s["process_us"]) < 0.01,
                  "invalid marker lifetime")
        late = [s["marker_to_exit_us"] / 1e6 for s in samples if s["exited"] > 15]
        summary.update(last_marker=max(s["relay"] + s["marker_after_relay"] for s in samples),
                       max_marker_gap=max(s["marker_to_exit_us"] for s in samples) / 1e6,
                       min_late_marker_gap=min(late, default=None))
    return result


def paired_trace(rows, controller, fixture, *, immediate=False):
    result = marker_trace(rows, controller, fixture)
    for summary, row in zip(result["batches"], rows[1:]):
        late = []
        lags = []
        for sample in row["samples"]:
            before = sample["marker_to_detach_us"]
            after = sample["detach_to_exit_us"]
            check(0 <= before and after >= sample["exit_gap_us"]
                  and abs(before + after - sample["marker_to_exit_us"]) < 0.01,
                  "invalid detach interval")
            if sample["exited"] > 15:
                late.append(before / 1e6)
            for thread in sample["other_threads"]:
                if immediate:
                    check("signal_lag" not in thread, "mixed peer protocols")
                    continue
                lag = thread["signal_lag"]
                check(0 <= lag <= row.get("exit_seconds", row.get("cleanup_seconds", 0)),
                      "invalid peer signal delay")
                if lag:
                    lags.append(lag)
        summary.update(min_late_before_detach=min(late, default=None),
                       max_before_detach=max(s["marker_to_detach_us"] for s in row["samples"]) / 1e6,
                       max_after_detach_us=max(s["detach_to_exit_us"] for s in row["samples"]),
                       delayed_signals=None if immediate else len(lags),
                       max_signal_lag=None if immediate else max(lags, default=0))
    return result


def deferred_trace(rows, controller, fixture):
    result = paired_trace(rows, controller, fixture)
    frequency = rows[1]["samples"][0]["frequency_hz"]
    for summary, row in zip(result["batches"], rows[1:]):
        # Only one pipe write, at detach. The first clock value is buffered.
        summary["last_detach_received"] = summary.pop("last_marker")
        errors, cpu, late = [], [], []
        for sample in row["samples"]:
            check(all(type(sample[k]) is int and sample[k] >= 0
                      for k in ("frequency_hz", "interval_ticks", "kernel_ticks", "user_ticks"))
                  and frequency == sample["frequency_hz"] > 0, "invalid interval counters")
            seconds = sample["interval_ticks"] / frequency
            error = abs(seconds * 1e6 - sample["marker_to_detach_us"])
            # Clock calls bracket the QPC pair. Flag >1 ms disagreement for manual review.
            check(error <= 1000, "exit clocks disagree")
            accounted = (sample["kernel_ticks"] + sample["user_ticks"]) / 10
            check(accounted <= sample["thread_cpu_us"], "invalid interval CPU")
            errors.append(error)
            cpu.append(accounted)
            if sample["exited"] > 15:
                late.append(seconds)
        summary.update(max_clock_delta_us=max(errors), max_interval_cpu_us=max(cpu),
                       min_late_interval=min(late, default=None))
    result["frequency_hz"] = frequency
    return result


def state_trace(rows, controller, fixture):
    result = marker_trace(rows, controller, fixture)
    offsets = (.75, 5, 15.1)
    for summary, row in zip(result["batches"], rows[1:]):
        observed = set()
        counts = [0] * len(offsets)
        late_observed = after_deadline = 0
        for sample in row["samples"]:
            states = sample["states"]
            check(isinstance(states, list) and len(states) <= len(offsets), "invalid snapshot count")
            previous = 0
            received = sample["relay"] + sample["marker_after_relay"]
            duration = sample["thread_after_relay"] - sample["marker_after_relay"]
            for i, event in enumerate(states):
                check(set(event) == {"start", "end", "threads", "state", "reason"},
                      "unexpected snapshot fields")
                check(max(previous, offsets[i]) <= event["start"] <= event["end"] <= duration,
                      "invalid live interval")
                check(type(event["threads"]) is int and event["threads"] > 0
                      and event["state"] in ("Initialized", "Ready", "Running", "Standby", "Wait",
                                             "Transition", "Unknown")
                      and (event["reason"] != "-") == (event["state"] == "Wait"),
                      "invalid live state")
                previous = event["end"]
                counts[i] += 1
                observed.add((event["threads"], event["state"], event["reason"]))
            if sample["exited"] > 15:
                late_observed += bool(states)
                after_deadline += any(received + event["start"] > 15 for event in states)
        summary.update(counts=counts, observed=sorted(observed), late_observed=late_observed,
                       after_deadline=after_deadline)
    return result


def review(root):
    reference = json.loads((root / "windows-host-revisit.json").read_bytes())
    directory = root / "windows-phases"
    results = {}
    for label, prefix, timing, short in (
            ("host", "phases", "windows-kernel-times.jsonl", "burst.jsonl"),
            ("guest", "guest", "windows-hyperv/timing.jsonl", "guest-burst.jsonl")):
        controls = read(root / timing)[0]["sha256"]
        check(controls["knix"] == reference["results"]["candidate"]["controller"], "different controller")
        samples = read(directory / short)
        system = samples[0]["system"]
        group = dict(burst=burst(samples, controls, system), system=system)
        for name, suffix in (("baseline", "rc"), ("candidate", "dev")):
            rows = read(directory / f"{prefix}-{suffix}.jsonl")
            check(rows[0]["system"] == system, "mixed operating systems")
            group[name] = phases(rows, reference["results"][name]["controller"], reference["fixture"])
        results[label] = group
    host = results["host"]
    check(read(directory / "burst.jsonl")[0]["sha256"] == read(directory / "guest-burst.jsonl")[0]["sha256"],
          "different control binaries")
    controls = read(directory / "burst.jsonl")[0]["sha256"]
    host["chains"] = chains(read(directory / "chain.jsonl"), controls, host["system"])
    held = read(directory / "hold.jsonl")
    check(held[0]["system"] == host["system"], "mixed operating systems")
    host["hold"] = phases(held, controls["knix"], reference["fixture"], holds=True)
    host["contexts"] = contexts(directory, controls, host["system"])
    identity = read(directory / "context-first.jsonl")[0]
    for label in ("depth", "depth-nested"):
        host[label] = depth(read(directory / f"{label}.jsonl"), identity)
    host["threads"] = {name: threads(read(directory / f"phase-{name}.jsonl"), controls, host["system"])
                       for name in ("threads", "recheck", "cmd", "ps")}
    observations = read(directory / "observed.jsonl")
    threads(observations, controls, host["system"])
    waits = []
    for run in observations[1:]:
        check(run["observation_exit"] == 0 and run["wait_states"], "no wait samples")
        last = 0
        for sample in run["wait_states"]:
            check(last < sample["seconds"] <= run["elapsed"] and len(sample["threads"]) == 1,
                  "bad wait sample")
            last = sample["seconds"]
            thread = sample["threads"][0]
            waits.append((thread["state"], thread["reason"]))
    host["waits"] = dict(samples=len(waits), states=sorted(set(waits)))
    for label in ("ps-dev", "cmd-dev-repeat", "ps-rc", "nested-dev", "depth-work"):
        samples = read(directory / f"{label}.jsonl")
        check(samples[0]["system"] == host["system"], "mixed operating systems")
        binary = reference["results"]["baseline"]["controller"] if label == "ps-rc" else controls["knix"]
        host[label] = phases(samples, binary, reference["fixture"])
    trace = read(directory / "trace.jsonl")
    check(trace[0]["system"] == host["system"], "mixed operating systems")
    host["trace"] = exit_trace(trace, controls["knix"], reference["fixture"])
    nested = read(directory / "trace-nested.jsonl")
    check(nested[0] == trace[0], "trace identity mismatch")
    host["trace-nested"] = exit_trace(nested, controls["knix"], reference["fixture"])
    for label in ("thread-direct", "thread-nested"):
        samples = read(directory / (label + ".jsonl"))
        check(samples[0] == trace[0], "thread trace identity mismatch")
        host[label] = thread_trace(samples, controls["knix"], reference["fixture"])
    for label in ("thread-all-direct", "thread-all-nested"):
        samples = read(directory / (label + ".jsonl"))
        check(samples[0] == trace[0], "all-thread trace identity mismatch")
        host[label] = thread_trace(samples, controls["knix"], reference["fixture"], all_threads=True)
    probe = json.loads((directory / "marker-build.json").read_bytes())
    proof = json.loads((root / "provenance/release-proofs.json").read_bytes())["packages"]["windows-x64"]
    check(probe["kind"] == "knix-exit-probe" and probe["generated"] == proof["generated"]
          and probe["baseline"] == proof["files"]["knix.exe"] == controls["knix"]
          and probe["controller"] != probe["baseline"], "invalid diagnostic build")
    for label in ("marker-direct", "marker-nested"):
        samples = read(directory / (label + ".jsonl"))
        check(samples[0] == dict(trace[0], controller=probe["controller"]), "probe identity mismatch")
        host[label] = marker_trace(samples, probe["controller"], reference["fixture"])
    for label in ("states-direct", "states-nested"):
        samples = read(directory / (label + ".jsonl"))
        check(samples[0] == dict(trace[0], controller=probe["controller"]), "state identity mismatch")
        host[label] = state_trace(samples, probe["controller"], reference["fixture"])
    paired = json.loads((directory / "paired-build.json").read_bytes())
    current = json.loads((root / "writev/release-proofs.json").read_bytes())["packages"]["windows-x64"]
    check(paired["kind"] == "knix-detach-probe" and paired["generated"] == current["generated"]
          and paired["baseline"] == current["files"]["knix.exe"] == controls["knix"]
          and paired["assembly"] == probe["assembly"] and paired["zig"] == probe["zig"]
          and paired["controller"] not in (probe["controller"], paired["baseline"]), "wrong paired build")
    for label in ("paired-initial", "paired-direct", "paired-nested", "paired-overlap"):
        samples = read(directory / (label + ".jsonl"))
        check(samples[0] == dict(trace[0], controller=paired["controller"]), "paired identity mismatch")
        host[label] = paired_trace(samples, paired["controller"], reference["fixture"],
                                   immediate=label == "paired-initial")
    deferred = json.loads((directory / "deferred-build.json").read_bytes())
    check(deferred["kind"] == "knix-deferred-probe" and
          all(deferred[key] == paired[key] for key in ("baseline", "generated", "assembly", "zig"))
          and deferred["controller"] not in (paired["controller"], probe["controller"], paired["baseline"])
          and deferred["builder"] == hashlib.sha256(Path(__file__).with_name("build_exit_probe.py").read_bytes()).hexdigest(),
          "wrong deferred build")
    # This run used the Windows fixture from the full GA matrix, unlike the historical paired run.
    windows_fixture = json.loads((root / "ga-check/fixtures.json").read_bytes())["windows-x64"]["concurrent.elf"]
    matrix = json.loads((root / "ga-check/windows-x64/matrix.json").read_bytes())
    check(matrix["controller"] == deferred["baseline"] and matrix["fixture"] == windows_fixture,
          "different Windows matrix inputs")
    for label in ("deferred-direct", "deferred-nested"):
        samples = read(directory / (label + ".jsonl"))
        check(samples[0] == dict(trace[0], controller=deferred["controller"], fixture=windows_fixture), "deferred identity mismatch")
        host[label] = deferred_trace(samples, deferred["controller"], windows_fixture)
    hashes = {name: hashlib.sha256(Path(__file__).with_name(name).read_bytes()).hexdigest()
              for name in ("exit_api.c", "windows_exit_api.py")}
    hashes["exit_api.exe"] = "8f4a05c5325b4243008309e87604cb82a3ea5282b389402786df99b23d5b5428"
    for label in ("api-direct", "api-nested"):
        host[label] = exit_api(read(directory / (label + ".jsonl")),
                               dict(system=host["system"], sha256=hashes))
    host["spacing"] = {name: spacing(read(directory / f"{name}.jsonl")[-1])
                       for name in ("phases-rc", "phases-dev", "cmd-dev-repeat", "trace")}
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    results = review(parser.parse_args().directory)
    print(json.dumps(results, indent=2))
    if any(v["status"] != "PASS" for r in results.values() for v in r.values()
           if isinstance(v, dict) and "status" in v):
        raise SystemExit(1)
