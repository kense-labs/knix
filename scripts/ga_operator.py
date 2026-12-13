"""Replay Linux x64 diagnostics and redacted policy reports without launching a guest."""
from datetime import datetime, timezone
import hashlib
import json
import re

from delivery import encode
from qualification import require

INVALID = """exclusive_missing_rw exclusive_number boolean_schema newer_schema fractional_schema unknown_field
relative_image timeout_low timeout_high uid_high gid_low fds_low
boolean_procs output_high memory_high nice_high rtprio_high tty_stdin
args_type env_name env_nul ro_parent ro_root overlap_work
overlap_ro duplicate_schema truncated nested oversized duplicate_env""".split()
HOST = dict(host="linux", backend="ptrace", execution=True)
CASES = {
    "mismatch": ("digest_mismatch", 2),
    "stale": ("digest_mismatch", 2),
    "missing": ("image_rejected", 126),
    "malformed": ("image_rejected", 126),
    "bare": ("controller_exit", 42),
    "write": ("controller_exit", 0),
    "busy": ("controller_exit", 126),
    "exclusive": ("controller_exit", 0),
    "timeout": ("controller_exit", 124),
}
CHANGED = "cwd gid max_fds max_procs memory_mb output_mb ro rw timeout_ms uid".split()


def archived_hash(report):
    payload = json.dumps(report, separators=(",", ":"), sort_keys=True, allow_nan=False).encode() + b"\n"
    return hashlib.sha256(payload).hexdigest()


def diagnostics(receipt, files):
    version = receipt["version"]["version"]
    require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-dev)?", version), "diagnostic version")
    expected = dict(controller=files["knix"], version=dict(name="knix", schema=1, version=version),
                    doctor=dict(HOST, schema=1, machine=62, page_size=4096, runtime_probe=False),
                    missing=dict(schema=1, error="read_failed"), malformed=dict(schema=1, error="elf_rejected", code=1),
                    inspected=[dict(schema=1, machine=m, entry=0x400078, segments=1, mapped_bytes=4096)
                               for m in (62, 183)])
    require(encode(receipt) == encode(expected), "diagnostic results differ")
    return dict(runtime_version=version, inspected_machines=[62, 183])


def policy(receipt, files, duration):
    require(set(receipt) == {"tool", "rejected", "unavailable", "reports"}
            and receipt["tool"] == files["knixctl.py"] and encode(receipt["rejected"]) == encode(dict.fromkeys(INVALID, 2))
            and encode(receipt["unavailable"]) == encode(dict(reuse=125, under_rw=125, under_exclusive=125)), "operator controls")
    reports = receipt["reports"]
    require(reports.keys() == CASES.keys(), "incomplete operator reports")
    seen, policies = set(), {}
    elapsed = 0
    for name, (phase, code) in CASES.items():
        item = reports[name]
        row = item["report"]
        require(set(item) == {"report", "archived_sha256"} and item["archived_sha256"] == archived_hash(row),
                "diagnostic archive mismatch")
        require(re.fullmatch("[0-9a-f]{32}", row["run_id"]) and row["run_id"] not in seen
                and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{6})?\+00:00", row["started"])
                and re.fullmatch("[0-9a-f]{64}", row["policy_sha256"])
                and type(row["elapsed_ns"]) is int and row["elapsed_ns"] > 0, "operator run metadata")
        stamp = datetime.fromisoformat(row["started"])
        require(stamp.tzinfo == timezone.utc and stamp.isoformat() == row["started"], "operator timestamp")
        seen.add(row["run_id"])
        policies[name] = row["policy_sha256"]
        elapsed += row["elapsed_ns"]
        expected = dict(schema=1, phase=phase, exit=code, run_id=row["run_id"], started=row["started"],
                        elapsed_ns=row["elapsed_ns"], policy_sha256=policies[name])
        if phase != "digest_mismatch":
            version = row["version"]
            require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-dev)?", version)
                    and version == reports["bare"]["report"]["version"], "operator version")
            expected.update(doctor=HOST, version=version, controller_sha256=files["knix"],
                            bootstrap_sha256=files["knix-bootstrap"])
        if phase == "image_rejected":
            expected.update(inspect=dict(error="read_failed" if name == "missing" else "elf_rejected"))
        if phase == "controller_exit":
            inspect = row["inspect"]
            require(type(row["launch_elapsed_ns"]) is int and 0 < row["launch_elapsed_ns"] <= row["elapsed_ns"]
                    and set(inspect) == {"machine", "entry", "segments", "mapped_bytes"}
                    and all(type(v) is int and v > 0 for v in inspect.values()) and inspect["machine"] == 62
                    and inspect == reports["bare"]["report"]["inspect"], "operator launch")
            expected.update(launch_elapsed_ns=row["launch_elapsed_ns"], inspect=inspect, returncode=code,
                            image_sha256=files["example.elf"], outcome="unknown" if code in (124, 126) else "returned")
        if name == "write":
            expected.update(previous_sha256=policies["bare"], changed=CHANGED)
        require(encode(row) == encode(expected), "unexpected operator report " + name)
    require(elapsed <= duration and len(set(policies.values())) == 5 and all(policies[a] == policies[b]
            for a, b in (("mismatch", "bare"), ("missing", "malformed"), ("write", "stale"), ("busy", "exclusive"))),
            "operator timing or policy correlation")
    return dict(reports=len(seen), rejected=len(receipt["rejected"]), changed=CHANGED)


def replay(gate, raw, files, duration, parse):
    prefix = b"diagnostics evidence " if gate == "O32" else b"operator evidence "
    lines = [line[len(prefix):] for line in raw.splitlines() if line.startswith(prefix)]
    require(len(lines) == 1, "missing or duplicate operator evidence")
    receipt = parse(lines[0])
    if gate == "O32":
        result = diagnostics(receipt, files)
        doctor = dict(schema=1, host="linux", backend="ptrace", machine=62,
                      page_size=4096, execution=True, runtime_probe=False)
        require(raw.splitlines() == [prefix + lines[0], b"diagnostics passed " + str(doctor).encode()],
                "unexpected diagnostic log content")
        return result
    result = policy(receipt, files, duration)
    log = raw.splitlines()
    require(len(log) == 3 and re.fullmatch(rb"rc-[0-9a-f]{12} linux-x64 checksums verified", log[0])
            and log[1] == prefix + lines[0] and log[2] == b"installed operator policy, audit and redaction passed",
            "unexpected operator log content")
    return result
