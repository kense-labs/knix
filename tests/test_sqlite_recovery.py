"""Negative controls for SQLite recovery evidence and WAL parsing."""
import json
from pathlib import Path
import unittest

from audit_sqlite import audit, check_case, check_exclusive
from sqlite_recovery import wal_tail

DOCS = Path(__file__).resolve().parents[1] / "docs"


class RecoveryTests(unittest.TestCase):
    def test_archive(self):
        earlier = audit(DOCS)
        self.assertEqual(earlier["cases"], 32)
        self.assertEqual(audit(DOCS, workspace=True), earlier)

    def test_exclusive_cleanup(self):
        path = DOCS / "evidence/ga-dev/workspace/linux-x64/recovery.json"
        for field, value in (("adopted_exits", []), ("locked_while_dirty", False), ("released", False),
                             ("released", 1), ("locked_while_dirty", 1)):
            records = json.loads(path.read_bytes())
            row = records["wal"]["kill"]["interrupt"]
            row["workspace"][field] = value
            hashes = {k: v["native"]["reopen"]["sha256"] for k, v in records.items()}
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "workspace recovery"):
                check_exclusive(records, row["controller"], hashes)

    def test_frames(self):
        header = bytes.fromhex("377f0682") + bytes(4) + (512).to_bytes(4, "big") + bytes(20)
        def frame(commit):
            return (1).to_bytes(4, "big") + int(commit).to_bytes(4, "big") + bytes(16+512)
        valid = header + frame(True) + frame(False)
        self.assertEqual(wal_tail(valid), dict(commit_frames=1, pending_frames=1))
        for bad in (b"", bytes(32), valid[:-1], header + frame(True), header + frame(False),
                    valid + frame(True), valid[:40] + b"X" + valid[41:]):
            with self.assertRaises(ValueError):
                wal_tail(bad)

    def test_tampered_report(self):
        path = DOCS / "evidence/ga-dev/sqlite/linux-x64/sqlite-wal-timeout.json"
        for phase, changes in (("create", dict(controller="native")),
                               ("interrupt", dict(exit=73)), ("interrupt", dict(seconds=.5)),
                               ("interrupt", dict(commit_frames=0)), ("interrupt", dict(pending_frames=0)),
                               ("recover", dict(stdout="(128, 8129)")), ("recover", dict(wal_bytes=512)),
                               ("reopen", dict(sha256="0"*64)), ("reopen", dict(bytes=1)),
                               ("recover", dict(exit=False)), ("create", dict(bytes=True)),
                               ("interrupt", dict(commit_frames=True)), ("interrupt", dict(pending_frames=True)),
                               ("recover", dict(wal_bytes=False)), ("create", dict(seconds=True))):
            case = json.loads(path.read_bytes())["upgrade"]
            old, new = case["create"]["controller"], case["recover"]["controller"]
            case[phase].update(changes)
            with self.subTest(phase=phase, changes=changes), self.assertRaises(ValueError):
                check_case(case, old, new, "wal", "timeout")


if __name__ == "__main__":
    unittest.main()
