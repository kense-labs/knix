"""Exercise SQLite writer exclusion and visibility across two guest processes."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

from sqlite_recovery import command

PROGRAM = """
import json, os, sqlite3, sys
mode = sys.argv[1]
def connect():
    return sqlite3.connect("balance.db", timeout=0, isolation_level=None)

def balance(db):
    return db.execute("SELECT amount FROM account").fetchone()[0]

db = connect()
assert db.execute("PRAGMA journal_mode=" + mode).fetchone() == (mode,)
db.execute("CREATE TABLE account(amount INTEGER)")
db.execute("INSERT INTO account VALUES(100)")
db.close()
# No open SQLite connection crosses fork. Each side gets its own file handles.
start, notify = os.pipe()
ack, signal = os.pipe()
child = os.fork()
if child == 0:
    os.close(notify)
    os.close(ack)
    assert os.read(start, 1) == b"L"
    db = connect()
    assert balance(db) == 100
    try:
        db.execute("BEGIN IMMEDIATE")
    except sqlite3.OperationalError as error:
        assert error.sqlite_errorcode == sqlite3.SQLITE_BUSY if hasattr(error, "sqlite_errorcode") else str(error) == "database is locked"
    else:
        raise AssertionError("second writer acquired lock")
    os.write(signal, b"B")
    assert os.read(start, 1) == b"C"
    db.execute("BEGIN IMMEDIATE")
    assert balance(db) == 110
    db.execute("UPDATE account SET amount=amount+5")
    db.execute("COMMIT")
    db.close()
    os._exit(0)

os.close(start)
os.close(signal)
db = connect()
db.execute("BEGIN IMMEDIATE")
db.execute("UPDATE account SET amount=amount+10")
assert balance(db) == 110
os.write(notify, b"L")
assert os.read(ack, 1) == b"B"
db.execute("COMMIT")
os.write(notify, b"C")
assert os.waitpid(child, 0) == (child, 0)
assert balance(db) == 115
db.close()
db = connect()
assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
assert db.execute("PRAGMA journal_mode").fetchone() == (mode,)
assert balance(db) == 115
print(json.dumps(dict(balance=balance(db), journal=mode, busy=True, integrity="ok")))
db.close()
"""


def exercise(work, binary, mode):
    work.mkdir()
    prefix = command(work, binary, 30000)
    child = subprocess.run([*prefix, "/usr/bin/python3", "-I", "-B", "-c", PROGRAM, mode],
                           cwd=work, capture_output=True, timeout=45)
    if child.returncode != 0 or child.stderr:
        raise RuntimeError((mode, work.name, child.returncode, child.stderr[:1000]))
    record = json.loads(child.stdout)
    if record != dict(balance=115, journal=mode, busy=True, integrity="ok"):
        raise ValueError("incorrect final balance or exclusion")
    if {p.name for p in work.iterdir()} != {"balance.db"}:
        raise ValueError("unexpected journal left behind")
    record["sha256"] = hashlib.sha256((work / "balance.db").read_bytes()).hexdigest()
    return record


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--knix", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    binary = args.knix.resolve(strict=True)
    results = dict(controller=hashlib.sha256(binary.read_bytes()).hexdigest())
    with tempfile.TemporaryDirectory() as directory:
        for mode in ("delete", "wal"):
            native = exercise(Path(directory) / (mode+"-native"), None, mode)
            guest = exercise(Path(directory) / (mode+"-guest"), binary, mode)
            if guest != native:
                raise ValueError((native, guest))
            results[mode] = dict(native=native, guest=guest)
            print(mode, "two-process writer exclusion, commit and reopen passed", flush=True)
    with args.report.open("x") as output:
        print(json.dumps(results, indent=2), file=output)
