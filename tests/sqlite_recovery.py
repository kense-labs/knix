"""Compare native and guest rollback of a real interrupted SQLite transaction."""
import argparse
import hashlib
import json
from pathlib import Path
import signal
import subprocess
import time
import tempfile

# Force dirty pages onto disk before abrupt exit, bypassing SQLite close.
PROGRAM = """
import os, sqlite3, sys
phase, fault, mode = sys.argv[1:]
wal = mode == "wal"
db = sqlite3.connect("ledger.db", isolation_level=None)
db.execute("PRAGMA synchronous=FULL")
db.execute("PRAGMA cache_size=4")
if phase == "create":
    assert db.execute("PRAGMA journal_mode=" + mode).fetchone() == (mode,)
    db.execute("CREATE TABLE ledger(id INTEGER PRIMARY KEY, amount INTEGER, payload BLOB)")
    db.execute("BEGIN")
    db.executemany("INSERT INTO ledger VALUES (?, ?, ?)", ((i, i, bytes([i])*3000) for i in range(128)))
    db.execute("COMMIT")
elif phase == "interrupt":
    assert db.execute("PRAGMA journal_mode").fetchone() == (mode,)
    if wal:
        db.execute("PRAGMA wal_autocheckpoint=0")
        db.execute("UPDATE ledger SET amount=amount+10 WHERE id=0")
    db.execute("BEGIN IMMEDIATE")
    db.execute("UPDATE ledger SET amount=999, payload=zeroblob(3000)")
    assert db.execute("SELECT min(amount) FROM ledger").fetchone() == (999,)
    if fault == "timeout":
        import time
        with open("dirty.ready", "xb") as marker:
            marker.write(b"uncommitted")
        time.sleep(60)
        raise RuntimeError("deadline missed")
    os._exit(73)
elif phase == "recover":
    assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
    assert db.execute("PRAGMA journal_mode").fetchone() == (mode,)
    expected = [(i, i + (10 if wal and i == 0 else 0), bytes([i])*3000) for i in range(128)]
    assert list(db.execute("SELECT * FROM ledger ORDER BY id")) == expected
    db.execute("UPDATE ledger SET amount=amount+1 WHERE id=0")
elif phase == "reopen":
    assert db.execute("SELECT sum(amount) FROM ledger").fetchone() == (8139 if wal else 8129,)
    assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
else:
    raise ValueError(phase)
print(db.execute("SELECT count(*),sum(amount) FROM ledger").fetchone())
db.close()
"""


def command(work, binary, deadline_ms):
    prefix = []
    if binary:
        prefix = [binary, "run", "--mem-limit", "256", "--max-fds", "128", "--timeout", str(deadline_ms)]
        for path in ("/usr", "/lib", "/lib64"):
            if Path(path).is_dir():
                prefix.extend(["--ro-dir", path, path])
        prefix.extend(["--rw", work, "--cwd", "/work", "--"])
    return prefix


def execute(work, binary, phase, fault, mode):
    timed = phase == "interrupt" and fault == "timeout"
    deadline = 3 if timed else 30
    prefix = command(work, binary, deadline * 1000)
    argv = [*prefix, "/usr/bin/python3", "-I", "-B", "-c", PROGRAM, phase, fault, mode]
    started = time.monotonic()
    with subprocess.Popen(argv, cwd=work, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
        try:
            # Only the native control is killed by this harness. Knix must
            # trigger its own deadline and finish cleanup within the guard.
            out, err = child.communicate(timeout=deadline if timed and not binary else deadline+15)
        except subprocess.TimeoutExpired:
            child.kill()
            out, err = child.communicate(timeout=5)
            if binary or not timed:
                raise
        elapsed = time.monotonic() - started
    expected = 73 if phase == "interrupt" else 0
    if timed:
        expected = 124 if binary else -signal.SIGKILL
        if elapsed < deadline-.05 or (work / "dirty.ready").read_bytes() != b"uncommitted":
            raise ValueError("interrupted before dirty transaction")
    expected_error = b"knix: guest timed out\n" if timed and binary else b""
    if child.returncode != expected or err != expected_error or (phase == "interrupt" and out):
        raise RuntimeError((phase, child.returncode, err[:500]))
    return child.returncode, out.decode().strip(), elapsed


def wal_tail(data):
    # SQLite WAL has a 32-byte header and 24-byte frame headers. Nonzero
    # database size marks a commit. Recovery itself checks the page contents.
    page_size = int.from_bytes(data[8:12], "big")
    stride = 24 + page_size
    if (data[:4] not in (bytes.fromhex("377f0682"), bytes.fromhex("377f0683"))
            or not 512 <= page_size <= 65536 or page_size & (page_size-1)
            or (len(data)-32) % stride):
        raise ValueError("invalid WAL layout")
    commits, pending = 0, 0
    for i in range(32, len(data), stride):
        if data[i+8:i+16] != data[16:24] or int.from_bytes(data[i:i+4], "big") == 0:
            raise ValueError("invalid WAL frame")
        if int.from_bytes(data[i+4:i+8], "big"):
            commits += 1
            pending = 0
        else:
            pending += 1
    if commits != 1 or not pending:
        raise ValueError("expected committed frame followed by uncommitted writes")
    return dict(commit_frames=commits, pending_frames=pending)


def exercise(work, writer, reader, fault, mode, runner=execute):
    database = work / "ledger.db"
    journal = work / "ledger.db-journal"
    wal = work / "ledger.db-wal"
    results = {}
    for phase in ("create", "interrupt", "recover", "reopen"):
        binary = writer if phase in ("create", "interrupt") else reader
        rc, output, elapsed, *observations = runner(work, binary, phase, fault, mode)
        data = database.read_bytes()
        if phase == "create":
            original = data
        frames = {}
        if phase == "interrupt" and mode == "wal":
            if data != original or journal.exists() or not (work / "ledger.db-shm").is_file():
                raise ValueError("unexpected WAL main database or sidecars")
            frames = wal_tail(wal.read_bytes())
        elif phase == "interrupt":
            if not journal.is_file() or journal.stat().st_size <= 512 or data == original:
                raise ValueError("missing hot journal or no writes reached the database")
        elif journal.exists() or wal.exists() or (work / "ledger.db-shm").exists():
            raise ValueError("unrecovered sidecar")
        results[phase] = dict(controller=hashlib.sha256(binary.read_bytes()).hexdigest() if binary else "native",
                              exit=rc, stdout=output, seconds=elapsed,
                              bytes=len(data), sha256=hashlib.sha256(data).hexdigest(),
                              journal_bytes=journal.stat().st_size if journal.exists() else 0,
                              wal_bytes=wal.stat().st_size if wal.exists() else 0, **frames)
        if observations:
            results[phase]["workspace"], = observations
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--knix", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--journal", choices=("delete", "wal"), default="delete")
    parser.add_argument("--fault", choices=("exit", "timeout"), default="exit")
    parser.add_argument("--previous-package", type=Path)
    args = parser.parse_args()
    current = args.knix.resolve(strict=True)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        cases = {"native": (None, None), "guest": (current, current)}
        if args.previous_package:
            from package_smoke import stage
            old, _ = stage(args.previous_package, root / "previous")
            if old.read_bytes() == current.read_bytes():
                raise ValueError("expected different controllers")
            cases.update(upgrade=(old, current), rollback=(current, old))
        results = {}
        for mode, (writer, reader) in cases.items():
            work = root / mode
            work.mkdir()
            results[mode] = exercise(work, writer, reader, args.fault, args.journal)
        for mode, observed in results.items():
            for phase, expected in results["native"].items():
                # Dirty pages may spill in a different order before recovery.
                # Native SIGKILL and Knix 124 are checked separately in execute.
                for key in ("stdout",) if phase == "interrupt" else ("exit", "stdout", "sha256"):
                    if expected[key] != observed[phase][key]:
                        raise ValueError(f"{mode} {phase} {key} mismatch")
        args.report.write_text(json.dumps(results, indent=2) + "\n")
    print("SQLite spill, interrupted transaction, recovery and reopen passed", args.journal, args.fault, list(cases))
