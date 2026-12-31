"""Audit the two-architecture O36 recovery matrix against both build records."""
import json
import math
from pathlib import Path
import re

from qualification import require


def check_case(record, writer, reader, journal, fault):
    require(journal in ("delete", "wal"), "unknown journal")
    require(fault in ("exit", "timeout", "kill"), "unknown fault")
    phases = ("create", "interrupt", "recover", "reopen")
    require(set(record) == set(phases), "incomplete database history")
    for name in phases:
        row = record[name]
        require(row["controller"] == (writer if name in phases[:2] else reader), "controller mismatch")
        require(type(row["seconds"]) in (int, float) and 0 < row["seconds"] < math.inf
                and type(row["exit"]) is int and type(row["bytes"]) is int and row["bytes"] > 0
                and all(type(row[k]) is int and row[k] >= 0 for k in ("wal_bytes", "journal_bytes")),
                "invalid measurement")
        require(re.fullmatch("[0-9a-f]{64}", row["sha256"]), "invalid hash")
        if name == "interrupt":
            expected = 73 if fault == "exit" else (-9 if writer == "native" or fault == "kill" else 124)
            require(row["exit"] == expected and row["stdout"] == "", "unexpected interruption")
            if fault == "timeout":
                require(row["seconds"] >= 2.95, "early timeout")
            if journal == "wal":
                require(row["wal_bytes"] > 32 and row["journal_bytes"] == 0
                        and type(row["commit_frames"]) is int and row["commit_frames"] == 1
                        and type(row["pending_frames"]) is int and row["pending_frames"] > 0
                        and row["sha256"] == record["create"]["sha256"], "missing WAL spill")
            else:
                require(row["journal_bytes"] > 512 and row["wal_bytes"] == 0
                        and row["sha256"] != record["create"]["sha256"], "missing rollback spill")
        else:
            total = 8128 if name == "create" else (8139 if journal == "wal" else 8129)
            require(row["exit"] == 0 and row["stdout"] == f"(128, {total})", "unexpected ledger")
            require(row["journal_bytes"] == row["wal_bytes"] == 0, "unremoved journal")
    require(all(record["recover"][key] == record["reopen"][key] for key in ("sha256", "bytes")),
            "unstable database")
    return record["reopen"]["sha256"]


def check_exclusive(records, controller, hashes):
    require(set(records) == {"delete", "wal"}, "missing journal")
    for journal, cases in records.items():
        require(set(cases) == {"native", "kill", "timeout"}, "missing failure mode")
        for case, history in cases.items():
            binary = "native" if case == "native" else controller
            digest = check_case(history, binary, binary, journal, "kill" if case == "kill" else "timeout")
            require(digest == hashes[journal], "exclusive database mismatch")
            if case == "native":
                continue
            for phase, row in history.items():
                dirty = phase == "interrupt"
                expected = dict(adopted_exits=[-9] if dirty and case == "kill" else [],
                                locked_while_dirty=dirty, released=True)
                require(row.get("workspace") == expected and row["workspace"]["released"] is True
                        and row["workspace"]["locked_while_dirty"] is dirty, "invalid workspace recovery")
                if not dirty:
                    require(row["sha256"] == cases["native"][phase]["sha256"], "native mismatch")


def check_workspace(directory, controller):
    reservation = json.loads((directory / "exclusive.json").read_bytes())
    require(reservation["controller"] == controller, "workspace controller mismatch")
    require(reservation["native"] == dict(during="busy", after="reserved", unchanged=True),
            "invalid native lock control")
    require(reservation["guest"] == dict(during="reserved", after="reserved", unchanged=True)
            and reservation["cross_controller_exclusion"] is False, "changed shared mount behavior")
    modes = ("--rw-exclusive/--rw", "--rw/--rw-exclusive", "--rw-exclusive/--rw-exclusive")
    require(reservation["guarded"] == {m: dict(during="mount_denied", after="reserved", unchanged=True)
                                       for m in modes}, "incomplete workspace exclusion")
    contention = json.loads((directory / "contention.json").read_bytes())
    require(contention["controller"] == controller, "writer controller mismatch")
    for journal in ("delete", "wal"):
        row = contention[journal]["guest"]
        require(row == contention[journal]["native"] and row["journal"] == journal
                and row["balance"] == 115 and row["busy"] is True and row["integrity"] == "ok"
                and re.fullmatch("[0-9a-f]{64}", row["sha256"]), "writer exclusion")


def audit(root, workspace=False):
    previous = json.loads((root / "rc-1bcf175.json").read_bytes())["targets"]
    data = root / "evidence/ga-dev"
    builds = data / "workspace" if workspace else data
    current = json.loads((builds / "rebuild.json").read_bytes())["targets"]
    old = {target: record["binaries"]["knix"] for target, record in previous.items()
           if target in ("linux-x64", "linux-arm64")}
    return audit_pair(builds if workspace else data / "sqlite", old, current, workspace)


def audit_pair(root, previous, current, workspace):
    hashes = {}
    count = 0
    for target in ("linux-x64", "linux-arm64"):
        old = previous[target]
        new = current[target]["matches"]["knix"]
        require(old != new, "identical builds")
        directory = root / target
        if workspace:
            check_workspace(directory, new)
        modes = dict(native=("native", "native"), guest=(new, new), upgrade=(old, new), rollback=(new, old))
        for journal in ("delete", "wal"):
            for fault in ("exit", "timeout"):
                path = directory / f"sqlite-{journal}-{fault}.json"
                records = json.loads(path.read_bytes())
                require(records.keys() == modes.keys(), "missing recovery mode")
                for mode, (writer, reader) in modes.items():
                    checksum = check_case(records[mode], writer, reader, journal, fault)
                    require(hashes.setdefault(journal, checksum) == checksum, "database mismatch")
                    count += 1
        if workspace:
            check_exclusive(json.loads((directory / "recovery.json").read_bytes()), new, hashes)
    return dict(cases=count, final_sha256=hashes)


if __name__ == "__main__":
    docs = Path(__file__).resolve().parents[1] / "docs"
    print(json.dumps(dict(previous=audit(docs), workspace=audit(docs, workspace=True))))
