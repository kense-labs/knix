"""Measure whether SQLite reservations cross independent Linux controllers.

Only use fresh disposable data. Neither contender writes any database pages.
"""
import argparse
import fcntl
import hashlib
import os
import json
from pathlib import Path
import subprocess
import tempfile
import time

from sqlite_recovery import command

PROGRAM = """
import sqlite3, sys, time
from pathlib import Path
role = sys.argv[1]
db = sqlite3.connect("balance.db", timeout=0, isolation_level=None)
if role == "create":
    db.execute("CREATE TABLE account(amount INTEGER)")
    db.execute("INSERT INTO account VALUES(100)")
elif role == "hold":
    db.execute("BEGIN IMMEDIATE")
    Path("ready").touch()
    for _ in range(500):
        if Path("release").exists(): break
        time.sleep(.02)
    else:
        raise RuntimeError("release timeout")
    db.execute("ROLLBACK")
else:
    try:
        db.execute("BEGIN IMMEDIATE")
    except sqlite3.OperationalError as error:
        assert str(error) == "database is locked"
        print("busy")
    else:
        db.execute("ROLLBACK")
        print("reserved")
assert db.execute("SELECT amount FROM account").fetchone() == (100,)
db.close()
"""


def probe(work, binary, holder="--rw", contender="--rw"):
    work.mkdir()
    def invocation(flag, phase):
        prefix = command(work, binary, 20000)
        if binary:
            index = prefix.index("--rw")
            prefix[index] = flag
            if phase == "try":
                # The same directory reached through an alternate name.
                prefix[index+1] = work.parent / (work.name + "-alias")
        return [*prefix, "/usr/bin/python3", "-I", "-B", "-c", PROGRAM, phase]

    if binary:
        (work.parent / (work.name + "-alias")).symlink_to(work, target_is_directory=True)

    def run(phase):
        result = subprocess.run(invocation(contender, phase), cwd=work, capture_output=True, timeout=10)
        if (phase == "try" and result.returncode == 126 and not result.stdout
                and result.stderr == b"knix: workspace busy or locking unavailable\n"):
            return "mount_denied"
        result.check_returncode()
        if result.stderr:
            raise RuntimeError(result.stderr)
        return result.stdout.strip().decode()

    run("create")
    original = (work / "balance.db").read_bytes()
    with subprocess.Popen(invocation(holder, "hold"), cwd=work, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as p:
        try:
            limit = time.monotonic()+10
            while not (work / "ready").is_file():
                if time.monotonic() >= limit or p.poll() is not None:
                    raise RuntimeError("missing holder")
                time.sleep(.01)
            during = run("try")
            if p.poll() is not None or during not in ("busy", "reserved", "mount_denied"):
                raise RuntimeError("invalid reservation measurement")
        finally:
            (work / "release").touch()
            out, err = p.communicate(timeout=15)
        if p.returncode or out or err:
            raise RuntimeError((p.returncode, err))
    after = run("try")
    if after != "reserved" or original != (work / "balance.db").read_bytes():
        raise RuntimeError("release failed or data changed")
    return dict(during=during, after=after, unchanged=True)


def host_lock(work, binary):
    work.mkdir()
    cmd = command(work, binary, 20000)
    index = cmd.index("--rw")
    cmd[index] = "--rw-exclusive"
    cmd.extend(["/usr/bin/python3", "-I", "-B", "-c", "print(42)"])
    fd = os.open(work, os.O_DIRECTORY | os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        refused = subprocess.run(cmd, capture_output=True, timeout=10)
        if (refused.returncode != 126 or refused.stdout or
                refused.stderr != b"knix: workspace busy or locking unavailable\n"):
            raise RuntimeError("failed to honor shared host lock")
    finally:
        os.close(fd)
    ok = subprocess.run(cmd, capture_output=True, timeout=30)
    if ok.returncode or ok.stdout.strip() != b"42" or ok.stderr:
        raise RuntimeError("workspace remained locked")
    conflict = [*cmd[:index], "--rw", work, *cmd[index:]]
    if subprocess.run(conflict, capture_output=True, timeout=10).returncode != 2:
        raise RuntimeError("ambiguous writable grants")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--knix", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--guard", action="store_true", help="verify opt-in directory exclusion")
    args = parser.parse_args()
    binary = args.knix.resolve(strict=True)
    with tempfile.TemporaryDirectory() as directory:
        native = probe(Path(directory) / "native", None)
        guest = probe(Path(directory) / "guest", binary)
        guarded = {}
        if args.guard:
            host_lock(Path(directory) / "host", binary)
            for a, b in (("--rw-exclusive", "--rw"), ("--rw", "--rw-exclusive"),
                         ("--rw-exclusive", "--rw-exclusive")):
                label = a + "/" + b
                guarded[label] = probe(Path(directory) / str(len(guarded)), binary, a, b)
                if guarded[label]["during"] != "mount_denied":
                    raise RuntimeError(f"missing exclusion {label}")
    if native["during"] != "busy":
        raise RuntimeError("missing native contention")
    result = dict(controller=hashlib.sha256(binary.read_bytes()).hexdigest(), native=native, guest=guest,
                  cross_controller_exclusion=guest == native, guarded=guarded)
    with args.report.open("x") as output:
        print(json.dumps(result, indent=2), file=output)
    print(result)
    if not args.guard and guest != native:
        raise SystemExit(1)
