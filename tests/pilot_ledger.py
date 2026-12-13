"""Deterministic demonstration for the pilot harness. No customer data."""
from pathlib import Path
import sqlite3
import sys
import time

phase = sys.argv[1]
db = sqlite3.connect("ledger.db")
if phase != "recover":
    db.execute("CREATE TABLE ledger(amount INTEGER)")
    db.executemany("INSERT INTO ledger VALUES (?)", [(int(line),) for line in Path("data").read_text().splitlines()])
    db.commit()
if phase == "interrupt":
    db.execute("UPDATE ledger SET amount=0")
    Path("dirty.ready").touch()
    time.sleep(60)
    raise SystemExit(1)
if phase == "recover":
    original = [int(line) for line in Path("data").read_text().splitlines()]
    if list(db.execute("SELECT amount FROM ledger ORDER BY rowid")) != [(n,) for n in original]:
        raise ValueError("interrupted changes survived")
    # Exercise the first successful write after recovery, including journal finalization.
    db.execute("UPDATE ledger SET amount=amount+1 WHERE rowid=1")
    db.commit()
    Path("dirty.ready").unlink()
if db.execute("PRAGMA integrity_check").fetchone() != ("ok",):
    raise ValueError("inconsistent database")
print(db.execute("SELECT count(*),sum(amount) FROM ledger").fetchone())
db.close()
