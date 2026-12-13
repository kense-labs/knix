"""Compare one approved deterministic offline job and its interrupted recovery on Linux."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import os
from pathlib import Path
import select
import shutil
import subprocess
import tempfile
from threading import Event
from time import monotonic_ns, sleep

from package_smoke import stage
from ga_arithmetic import recovery_ms
from qualification import require

MODES = ("native", "standard", "exclusive")
TIMEOUT_ERROR = b"knix: guest timed out\n"


def stream_digest(stream):
    h = sha256()
    for chunk in iter(lambda: stream.read(65536), b""):
        h.update(chunk)
    return h.hexdigest()


def digest(path):
    with path.open("rb") as f:
        return stream_digest(f)


def contents(root):
    files = []
    for path in sorted(root.rglob("*")):
        require(not path.is_symlink() and (path.is_file() or path.is_dir()), "expected regular workspace")
        files.append((path.relative_to(root).as_posix(), digest(path) if path.is_file() else None))
    return sha256(json.dumps(files).encode()).hexdigest()


def sample_rss(pid, stop, psutil, descendants):
    root = psutil.Process(pid)
    peak = count = 0
    trace = {}
    while not stop.is_set():
        try:
            total = root.memory_info().rss
            for child in descendants(root, "local", trace):
                try:
                    total += child.memory_info().rss
                except psutil.NoSuchProcess:
                    pass
            if total > 0:
                peak = max(peak, total)
                count += 1
        except psutil.NoSuchProcess:
            break
        stop.wait(.002)
    return peak, count, trace.get("sampler_fallbacks", 0)


def wait_exit(proc, deadline):
    # Timestamp exit independently of RSS collection. Do not reap until the sampler stops.
    try:
        fd = os.pidfd_open(proc.pid)
    except (AttributeError, OSError):
        while monotonic_ns() < deadline:
            if os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None:
                return True, "waitid"
            sleep(.002)
        return False, "waitid"
    try:
        poll = select.poll()
        poll.register(fd, select.POLLIN)
        while True:
            left = deadline - monotonic_ns()
            if left <= 0:
                return False, "pidfd"
            if poll.poll((left + 999999) // 1000000):
                return True, "pidfd"
    finally:
        os.close(fd)


def execute(spec, binary, mode, work, action, expected_input):
    # Keep the first short job observable even when sampler imports are cold.
    import psutil
    from concurrency import descendants

    # Take the input digest outside the measured process lifetime.
    before = contents(work)
    require(before == expected_input, "pilot input discontinuity")
    interrupted = action == "interrupt"
    timeout = spec["cancel_ms"] if interrupted else spec["timeout_ms"]
    guest = mode != "native"
    command = []
    if guest:
        command = [binary, "run", "--timeout", str(timeout), "--max-fds", "128", "--mem-limit", "256"]
        for directory in spec["libraries"]:
            command.extend(["--ro-dir", directory, directory])
        command.extend(["--rw-exclusive" if mode == "exclusive" else "--rw", work, "--cwd", "/work", "--"])
    command.extend([spec["image"], *spec[action]])
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        kill_sent_ns = None
        stop = Event()
        with ThreadPoolExecutor(max_workers=1) as pool:
            start = monotonic_ns()
            limit = start + timeout * 10**6
            with subprocess.Popen(command, cwd=work, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr) as p:
                try:
                    rss = pool.submit(sample_rss, p.pid, stop, psutil, descendants)
                    exited, clock = wait_exit(p, limit + (15 * 10**9 if guest else 0))
                    if not exited:
                        if guest or not interrupted:
                            raise TimeoutError("pilot deadline exceeded")
                        kill_sent_ns = monotonic_ns() - start
                        p.kill()
                        if not wait_exit(p, monotonic_ns() + 15 * 10**9)[0]:
                            raise TimeoutError("pilot cancellation overdue")
                    elapsed = monotonic_ns() - start
                    stop.set()
                    peak, samples, fallbacks = rss.result()
                finally:
                    stop.set()
                    if p.poll() is None:
                        p.kill()
                    rc = p.wait(timeout=15)
        require(peak > 0, "task too short for an RSS observation")
        stdout.seek(0)
        stderr.seek(0)
        out, error = stream_digest(stdout), stream_digest(stderr)
    row = dict(elapsed_ns=elapsed, rss=peak, timing=clock, rss_samples=samples,
               sampler_fallbacks=fallbacks, stdout=out, stderr=error,
               input_workspace=before, workspace=contents(work), exit=rc)
    if interrupted:
        marker = work / "dirty.ready"
        require(marker.is_file(), "missing interruption marker")
        row.update(marker_sha256=digest(marker), kill_sent_ns=kill_sent_ns)
        check_cancellation(row, mode, timeout)
    else:
        require(rc == 0 and error == sha256(b"").hexdigest(), "pilot job failed")
    return row


def check_cancellation(row, mode, timeout):
    sent = row["kill_sent_ns"]
    elapsed = row["elapsed_ns"]
    require(hash_value(row["marker_sha256"]) and type(elapsed) is int and type(row["exit"]) is int
            and hash_value(row["stderr"]), "missing cancellation evidence")
    if mode == "native":
        require(row["exit"] == -9 and type(sent) is int and timeout * 10**6 <= sent <= elapsed,
                "native cancellation not confirmed")
    else:
        require(row["exit"] == 124 and sent is None and elapsed >= (timeout - 50) * 10**6
                and row["stderr"] == sha256(TIMEOUT_ERROR).hexdigest(),
                f"guest cancellation not confirmed (exit {row['exit']})")


def fingerprint(value):
    canonical = json.dumps(value, allow_nan=False, sort_keys=True, separators=(",", ":"))
    return sha256(canonical.encode()).hexdigest()


def hash_value(value):
    return type(value) is str and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def check_expectations(expected, pilot, image, dataset, spec_digest):
    require(set(expected) == {"schema", "pilot_id", "image", "dataset", "spec_sha256", "run", "recover"}
            and type(expected["schema"]) is int and expected["schema"] == 1, "invalid expectations")
    require(expected["pilot_id"] == pilot and pilot and pilot == pilot.strip(), "wrong expected pilot")
    for key, actual in (("image", image), ("dataset", dataset), ("spec_sha256", spec_digest)):
        require(hash_value(actual) and expected[key] == actual, "changed pilot " + key)
    for phase in ("run", "recover"):
        result = expected[phase]
        require(set(result) == {"stdout", "workspace"} and all(hash_value(v) for v in result.values()),
                "expected output and workspace hashes required")


def check_result(expected, row, recovery):
    phase = "recover" if recovery else "run"
    require(all(row[key] == value for key, value in expected[phase].items()),
            "unexpected business result during " + phase)


def measure(spec, package, directory, count, expected):
    require(os.getuid() != 0 and count > 0, "unprivileged Linux user and positive samples required")
    for name in ("run", "interrupt", "recover", "libraries"):
        require(isinstance(spec[name], list) and all(type(x) is str for x in spec[name]), "argument array")
    require(all(type(spec[key]) is int and 100 <= spec[key] <= 259290000
                for key in ("timeout_ms", "cancel_ms")), "invalid timeout")
    require(Path(spec["image"]).is_absolute(), "absolute image required")
    source = Path(spec["data"]).resolve(strict=True)
    require(source.is_dir() and not (source / "dirty.ready").exists(), "expected clean data directory")
    require(source != directory and source not in directory.parents, "temporary directory inside dataset")
    dataset = contents(source)
    image = digest(Path(spec["image"]))
    spec_digest = fingerprint(spec)
    check_expectations(expected, spec["pilot_id"], image, dataset, spec_digest)
    archive, = package.glob("*.zip")
    package_hash = digest(archive)
    binary, meta = stage(package, directory / "install")
    records = {mode: [] for mode in MODES}
    for i in range(count + 1):
        for mode in MODES[i % 3:] + MODES[:i % 3]:
            with tempfile.TemporaryDirectory(dir=directory) as tmp:
                work = Path(tmp) / "work"
                shutil.copytree(source, work)
                if i == count:
                    interruption = execute(spec, binary, mode, work, "interrupt", dataset)
                    row = execute(spec, binary, mode, work, "recover", interruption["workspace"])
                    row["interruption"] = interruption
                else:
                    row = execute(spec, binary, mode, work, "run", dataset)
                check_result(expected, row, i == count)
                records[mode].append(row)
        require(len({(rows[-1]["stdout"], rows[-1]["workspace"]) for rows in records.values()}) == 1,
                f"native and guest results differ in sample {i}")
    require(contents(source) == dataset and digest(Path(spec["image"])) == image, "pilot inputs changed")
    require(all(digest(binary.with_name(n)) == meta["files"][n] for n in ("knix", "knix-bootstrap")),
            "controller changed")
    require(digest(archive) == package_hash, "package changed")
    return dict(schema=5, spec_sha256=spec_digest, expectations_sha256=fingerprint(expected),
                zip_sha256=package_hash, pilot_id=spec["pilot_id"], image=image, dataset=dataset,
                cancel_ms=spec["cancel_ms"],
                controller=meta["files"]["knix"], bootstrap=meta["files"]["knix-bootstrap"], records=records)


def validate_release(report, inventory, pilot, expected):
    require(report["schema"] == 5, "pilot must record cancellation and recovery inputs")
    return validate(report, inventory, pilot, expected)


def validate(report, inventory, pilot, expected):
    require(type(report["schema"]) is int and report["schema"] in (3, 4, 5) and report["zip_sha256"] == inventory["zip_sha256"], "wrong pilot package")
    require(report["pilot_id"] == pilot and pilot.strip() == pilot and pilot, "wrong pilot")
    for field, name in (("controller", "knix"), ("bootstrap", "knix-bootstrap")):
        require(report[field] == inventory["files"][name]["sha256"], "pilot package mismatch")
    check_expectations(expected, pilot, report["image"], report["dataset"], report["spec_sha256"])
    require(report["expectations_sha256"] == fingerprint(expected), "different expected results")
    timeout = report["cancel_ms"]
    require(type(timeout) is int and 100 <= timeout <= 259290000, "invalid interruption deadline")
    records = report["records"]
    require(set(records) == set(MODES) and len(records["native"]) >= 2, "incomplete pilot")
    if report["schema"] >= 4:
        clock = records["native"][0]["timing"]
        require(clock in ("pidfd", "waitid"), "unsupported pilot clock")
        for rows in records.values():
            require(isinstance(rows, list) and len(rows) == len(records["native"]), "unpaired timing records")
            for row in [*rows, rows[-1]["interruption"]]:
                require(row["timing"] == clock and type(row["rss_samples"]) is int and row["rss_samples"] > 0
                        and type(row["sampler_fallbacks"]) is int and row["sampler_fallbacks"] >= 0,
                        "inconsistent pilot sampling")
    for mode, rows in records.items():
        require(len(rows) == len(records["native"]), "unpaired jobs")
        for i, row in enumerate(rows):
            require(type(row["exit"]) is int and row["exit"] == 0 and all(type(row[k]) is int and row[k] > 0 for k in ("rss", "elapsed_ns")),
                    "failed job or missing measurement")
            require(all(hash_value(row[k]) and row[k] == records["native"][i][k] for k in ("stdout", "workspace")),
                    "native outcome mismatch")
            check_result(expected, row, i == len(rows)-1)
            require(("interruption" in row) == (i == len(rows)-1), "missing recovery")
        stopped = rows[-1]["interruption"]
        if report["schema"] == 5:
            check_cancellation(stopped, mode, timeout)
            require(all(row["stderr"] == sha256(b"").hexdigest() for row in rows),
                    "unexpected pilot diagnostics")
            require(all(row["input_workspace"] == report["dataset"] for row in [*rows[:-1], stopped])
                    and rows[-1]["input_workspace"] == stopped["workspace"], "pilot input discontinuity")
        require(all(hash_value(stopped[k]) for k in ("stdout", "workspace"))
                and stopped["workspace"] != report["dataset"], "missing interruption state")
        require(type(stopped["exit"]) is int and stopped["exit"] == (-9 if mode == "native" else 124)
                and type(stopped["elapsed_ns"]) is int and stopped["elapsed_ns"] >= (timeout-50)*10**6
                and type(stopped["rss"]) is int and stopped["rss"] > 0, "unconfirmed interruption")
    return summarize(report)


def timing_summary(report):
    if report["schema"] == 3:
        return dict(timing="inline", schema=3)
    result = dict(timing=report["records"]["native"][0]["timing"], schema=report["schema"], modes={})
    for mode, rows in report["records"].items():
        measured = [*rows, rows[-1]["interruption"]]
        result["modes"][mode] = dict(min_rss_samples=min(row["rss_samples"] for row in measured),
                                     sampler_fallbacks=sum(row["sampler_fallbacks"] for row in measured))
    return result


def summarize(report):
    result = {}
    for mode, rows in report["records"].items():
        jobs, recovery = rows[:-1], rows[-1]
        ns = [row["elapsed_ns"] for row in jobs]
        result[mode] = dict(jobs=len(jobs), wall_ns=sum(ns), elapsed_ns=ns,
                            peak_rss_bytes=max(recovery["interruption"]["rss"], max(row["rss"] for row in rows)),
                            recovery_ms=recovery_ms(recovery["elapsed_ns"]))
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("spec", "package", "out"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--samples", type=int, required=True)
    parser.add_argument("--expectations", type=Path, required=True,
                        help="approved result hashes for the deterministic job and recovery")
    args = parser.parse_args()
    expected = json.loads(args.expectations.read_bytes())
    args.out.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory() as tmp:
        report = measure(json.loads(args.spec.read_bytes()), args.package, Path(tmp), args.samples, expected)
    inventory = json.loads((args.package / "dependencies.json").read_bytes())
    measured = validate_release(report, inventory, report["pilot_id"], expected)
    for name, data in (("pilot", report), ("measurements", measured), ("expectations", expected)):
        (args.out / (name + ".json")).write_text(json.dumps(data, indent=2) + "\n")
