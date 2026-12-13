"""Monotonic per-target delivery decisions in a locally trusted SQLite file."""
from contextlib import closing, contextmanager
import os
import re
import sqlite3
import time


@contextmanager
def transaction(path):
    # A lost database must not implicitly reset the client's generation floor.
    uri = path.resolve(strict=True).as_uri() + "?mode=rw"
    with closing(sqlite3.connect(uri, uri=True, timeout=10)) as db:
        db.execute("PRAGMA synchronous=FULL")
        with db:
            db.execute("BEGIN IMMEDIATE")
            yield db


def initialize(path, target, minimum):
    if not 1 <= minimum <= 2**63 - 1:
        raise ValueError("invalid initial generation")
    os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    with transaction(path) as db:
        db.execute("""CREATE TABLE current_decision (
            id INTEGER PRIMARY KEY CHECK(id=1), target TEXT NOT NULL,
            generation INTEGER NOT NULL CHECK(generation >= 1),
            kind TEXT NOT NULL CHECK(kind IN ('initial','approval','withdrawal')),
            digest TEXT NOT NULL)""")
        db.execute("INSERT INTO current_decision VALUES(1, ?, ?, 'initial', '')", (target, minimum))
        db.execute("PRAGMA user_version=1")


def permitted(previous, generation, same, initial, revoked, withdrawal):
    if generation < previous:
        return False
    if generation > previous or initial:
        return True
    if revoked:
        return withdrawal and same
    return withdrawal or same


def advance(path, entry, digest):
    generation = entry["generation"]
    withdrawal = entry["approved"] is None
    with transaction(path) as db:
        if db.execute("PRAGMA user_version").fetchone() != (1,):
            raise ValueError("unsupported delivery state")
        row, = db.execute("SELECT target, generation, kind, digest FROM current_decision WHERE id=1")
        target, previous, kind, old = row
        if (target != entry["target"] or type(previous) is not int or previous < 1
                or kind not in ("initial", "approval", "withdrawal")
                or not (old == "" if kind == "initial" else re.fullmatch("[0-9a-f]{64}", old))):
            raise ValueError("invalid delivery state or target")
        if entry["expires"] <= time.time():
            raise ValueError("expired decision")
        if not permitted(previous, generation, digest == old, kind == "initial",
                         kind == "withdrawal", withdrawal):
            raise ValueError("stale or conflicting decision")
        db.execute("UPDATE current_decision SET generation=?, kind=?, digest=? WHERE id=1",
                   (generation, "withdrawal" if withdrawal else "approval", digest))
