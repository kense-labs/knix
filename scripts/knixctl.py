"""Validate, compare and run trusted Knix operator policies with redacted reports."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import zipfile

# v1 mirrors the common Linux and Windows launcher options. No free-form flags.
NUMERIC = {
    "uid": ("--uid", 0, 4294967294), "gid": ("--gid", 0, 4294967294),
    "timeout_ms": ("--timeout", 100, 259290000), "output_mb": ("--output-limit", 1, 64),
    "memory_mb": ("--mem-limit", 1, 256), "max_fds": ("--max-fds", 8, 256),
    "max_procs": ("--max-procs", 1, 16), "nice": ("--rlimit-nice", 0, 40),
    "rtprio": ("--rlimit-rtprio", 0, 99),
}
FIELDS = set(NUMERIC) | {"schema", "image", "args", "env", "ro", "ro_dir", "rw", "cwd", "stdin",
                         "tty", "sched_deadline", "exclusive_workspace"}


def require(condition):
    if not condition:
        raise ValueError("invalid policy")


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(obj):
    return hashlib.sha256(encode(obj)).hexdigest()


def text(value):
    require(isinstance(value, str) and "\0" not in value)
    value.encode("utf-8")
    return value


def absolute(value):
    require(Path(text(value)).is_absolute())
    return value


def guest(value):
    require(text(value).startswith("/") and "\\" not in value)
    require(value == "/" or all(part not in ("", ".", "..") for part in value[1:].split("/")))
    return value


def command(policy):
    require(type(policy) is dict and policy.keys() <= FIELDS)
    require(type(policy.get("schema")) is int and policy["schema"] == 1)
    image = absolute(policy.get("image"))
    argv = ["run"]
    for name, (flag, low, high) in NUMERIC.items():
        if name in policy:
            value = policy[name]
            require(type(value) is int and low <= value <= high)
            argv.extend([flag, str(value)])
    for name in ("tty", "sched_deadline"):
        require(type(policy.get(name, False)) is bool)
        if policy.get(name):
            argv.append("--" + name.replace("_", "-"))
    require(not (policy.get("tty") and "stdin" in policy))
    exclusive = policy.get("exclusive_workspace", False)
    require(type(exclusive) is bool)
    if exclusive:
        require(sys.platform in ("linux", "win32") and "rw" in policy)
    for key in ("rw", "stdin"):
        if key in policy:
            flag = "--rw-exclusive" if key == "rw" and exclusive else "--" + key
            argv.extend([flag, absolute(policy[key])])
    if "cwd" in policy:
        argv.extend(["--cwd", guest(policy["cwd"])])
    mounts = {"/work"} if "rw" in policy else set()
    for key in ("ro", "ro_dir"):
        grants = policy.get(key, {})
        require(type(grants) is dict)
        for path, host in sorted(grants.items()):
            require(guest(path) != "/")
            require(all(path != other and not path.startswith(other + "/") and
                        not other.startswith(path + "/") for other in mounts))
            mounts.add(path)
            argv.extend(["--" + key.replace("_", "-"), path, absolute(host)])
    env = policy.get("env", {})
    require(type(env) is dict)
    for name, value in sorted(env.items()):
        require(re.fullmatch("[A-Za-z_][A-Za-z_0-9]*", name))
        argv.extend(["--env", name + "=" + text(value)])
    args = policy.get("args", [])
    require(type(args) is list)
    return [*argv, "--", image, *(text(arg) for arg in args)]


def load(path):
    with path.open("rb") as stream:
        data = stream.read(65537)
    require(len(data) <= 65536)
    obj = json.loads(data.decode("utf-8"), object_pairs_hook=unique)
    return obj, command(obj)


def summary(policy, previous):
    record = {"schema": 1, "policy_sha256": digest(policy)}
    if previous:
        old, _ = load(previous)
        record.update(previous_sha256=digest(old),
                      changed=sorted(k for k in FIELDS if old.get(k) != policy.get(k)))
    return record


def file_hash(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def metadata(binary, action, *args):
    result = subprocess.run([binary, action, "--json", *args], capture_output=True, timeout=15)
    data = json.loads(result.stdout)
    require(data["schema"] == 1)
    if action == "doctor":
        require(data["host"] in ("linux", "macos", "windows"))
        require(data["backend"] in ("ptrace", "inspect-only", "appcontainer"))
        require(type(data["execution"]) is bool)
        return {k: data[k] for k in ("host", "backend", "execution")}
    if action == "version":
        require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-dev)?", data["version"]))
        return data["version"]
    if result.returncode:
        require(data["error"] in ("elf_rejected", "read_failed"))
        return {"error": data["error"]}
    keys = ("machine", "entry", "segments", "mapped_bytes")
    require(all(type(data[k]) is int for k in keys))
    return {k: data[k] for k in keys}


def run(args, policy, argv, record):
    binary = Path(__file__).resolve().with_name("knix.exe" if os.name == "nt" else "knix")
    # A fresh directory outside guest mounts keeps reports separate from guest output.
    dest = args.report.resolve()
    for path in [*policy.get("ro_dir", {}).values(), *([policy["rw"]] if "rw" in policy else [])]:
        mount = Path(path).resolve(strict=True)
        require(dest != mount and mount not in dest.parents)
    dest.mkdir(mode=0o700)
    record.update(run_id=os.urandom(16).hex(), started=datetime.now(timezone.utc).isoformat(), phase="preflight")
    start = time.perf_counter_ns()
    code = 125
    try:
        if args.expect is not None and args.expect != record["policy_sha256"]:
            record["phase"] = "digest_mismatch"
            code = 2
        else:
            record["controller_sha256"] = file_hash(binary)
            if sys.platform.startswith("linux"):
                record["bootstrap_sha256"] = file_hash(binary.with_name("knix-bootstrap"))
            record["version"] = metadata(binary, "version")
            record["doctor"] = metadata(binary, "doctor")
            record["inspect"] = metadata(binary, "inspect", policy["image"])
            if "error" in record["inspect"]:
                record["phase"] = "image_rejected"
                code = 126
            elif not record["doctor"]["execution"]:
                record["phase"] = "unavailable"
            else:
                record["image_sha256"] = file_hash(Path(policy["image"]))
                record["phase"] = "launch"
                launch = time.perf_counter_ns()
                child = subprocess.run([binary, *argv])
                # A guest can return the controller's reserved status codes.
                outcome = ("signaled" if child.returncode < 0 else
                           "unknown" if child.returncode in (124, 125, 126, 127) else "returned")
                record.update(phase="controller_exit", returncode=child.returncode, outcome=outcome,
                              launch_elapsed_ns=time.perf_counter_ns() - launch)
                code = child.returncode if child.returncode >= 0 else 128 - child.returncode
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        record["phase"] += "_failed"
    finally:
        record.update(elapsed_ns=time.perf_counter_ns() - start, exit=code)
        payload = encode(record) + b"\n"
        (dest / "report.json").write_bytes(payload)
        with zipfile.ZipFile(dest / "diagnostics.zip", "x") as archive:
            archive.writestr("report.json", payload)
    return code


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="action", required=True)
    for name in ("check", "run"):
        action = commands.add_parser(name, allow_abbrev=False)
        action.add_argument("policy", type=Path)
        action.add_argument("--previous", type=Path)
        if name == "run":
            action.add_argument("--report", required=True, type=Path)
            action.add_argument("--expect", help="approved policy SHA-256")
    args = parser.parse_args()
    try:
        policy, argv = load(args.policy)
        record = summary(policy, args.previous)
        if args.action == "check":
            print(encode(record).decode())
            return 0
    except (ValueError, OSError, RecursionError, OverflowError):
        print('{"schema":1,"error":"invalid_policy"}', file=sys.stderr)
        return 2
    try:
        return run(args, policy, argv, record)
    except (OSError, ValueError, RuntimeError):
        print('{"schema":1,"error":"report_unavailable"}', file=sys.stderr)
        return 125


if __name__ == "__main__":
    sys.exit(main())
