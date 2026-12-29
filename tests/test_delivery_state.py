"""Exercise the persistent decision predicate and real SQLite transaction boundaries."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from itertools import product
import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest

from archive_inputs import archived

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from delivery_state import initialize, advance, permitted

CRASH = """
from contextlib import contextmanager
import hashlib
import json, os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import delivery_state
normal = delivery_state.transaction
@contextmanager
def crash(path):
    with normal(path) as db:
        yield db
        if sys.argv[3] == "before":
            os._exit(73)
    os._exit(74)
delivery_state.transaction = crash
delivery_state.advance(Path(sys.argv[2]), json.loads(sys.argv[4]), 'a'*64)
"""


class DeliveryState(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "approval #1.db"
        self.target = "linux-x64"
        initialize(self.path, self.target, 3)

    def row(self):
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchall(), [("ok",)])
            return db.execute("SELECT generation,kind FROM current_decision").fetchone()

    def decision(self, generation, withdrawal=False):
        return dict(generation=generation, target=self.target, expires=int(time.time())+60,
                    approved=None if withdrawal else {})

    def test_transition_classes(self):
        for previous, generation in product((1, 2, 2**63-1), repeat=2):
            for kind, same, withdraw in product(("initial", "approval", "withdrawal"), (False, True), (False, True)):
                if previous != generation:
                    expected = generation > previous
                elif kind == "withdrawal":
                    expected = withdraw and same
                elif kind == "initial":
                    expected = True
                else:
                    expected = withdraw or same
                self.assertEqual(permitted(previous, generation, same, kind == "initial",
                                           kind == "withdrawal", withdraw), expected)

    def test_proof_identity(self):
        base = ROOT / "docs/evidence/ga-dev/delivery-state"
        linux, mac = [json.loads((base / f"{name}.json").read_bytes()) for name in ("linux", "macos")]
        self.assertNotEqual(linux.pop("tool"), mac.pop("tool"))
        self.assertEqual(linux, mac)
        self.assertEqual((linux["checks"], linux["reachable"], linux["replay"]), (11, 10, "counterexample"))
        self.assertEqual(linux["lost_withdrawal"], "counterexample")
        for file in ("scripts/delivery_state.py", "tests/delivery_proof/state.c", "tests/delivery_proof/verify.py"):
            content = (ROOT / file).read_bytes().replace(b"\r\n", b"\n")
            self.assertEqual(linux["sha256"][Path(file).name], hashlib.sha256(content).hexdigest())

    def test_proof_rejects_changed_bindings(self):
        root = self.path.parent
        (root / "scripts").mkdir()
        source = (ROOT / "scripts/delivery_state.py").read_text()
        for old, new in (("digest == old", "True"), ('(generation, "withdrawal" if', '(previous, "withdrawal" if')):
            changed = source.replace(old, new)
            self.assertNotEqual(source, changed)
            (root / "scripts/delivery_state.py").write_text(changed)
            result = subprocess.run([sys.executable, ROOT / "tests/delivery_proof/verify.py"],
                                    cwd=root, capture_output=True, text=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("unmodeled decision guard or persistence mapping", result.stderr)
            self.assertFalse((root / "build/delivery-proof/report.json").exists())

    def test_publication_identity(self):
        base = ROOT / "docs/evidence/ga-dev/delivery-state"
        linux, mac = [json.loads((base / f"publication-{name}.json").read_bytes()) for name in ("linux", "macos")]
        self.assertNotEqual(linux.pop("tool"), mac.pop("tool"))
        self.assertEqual(linux, mac)
        self.assertEqual((linux["checks"], linux["reachable"], linux["generation_only"]), (8, 8, "counterexample"))
        self.assertEqual(linux["ignored_sync"], "counterexample")
        for file in ("scripts/delivery.py", "scripts/delivery_state.py", "tests/delivery_proof/verify.py",
                     "tests/delivery_proof/publication.c", "tests/delivery_proof/publication.py"):
            content = archived(file).replace(b"\r\n", b"\n")
            self.assertEqual(linux["sha256"][Path(file).name], hashlib.sha256(content).hexdigest())
        state = json.loads((base / "linux.json").read_bytes())
        self.assertEqual(linux["sha256"]["decision.h"], state["sha256"]["decision.h"])

    def test_publication_rejects_missing_guard(self):
        root = self.path.parent
        (root / "scripts").mkdir()
        text = (ROOT / "scripts/delivery.py").read_text()
        for line in ("            require_current(db, entry, digest)",
                     "                    os.fsync(stream.fileno())",
                     "        sync_directory(staged)",
                     "                sync_directory(destination.parent)"):
            changed = text.replace(line + "\n", "")
            self.assertNotEqual(changed, text)
            (root / "scripts/delivery.py").write_text(changed)
            result = subprocess.run([sys.executable, ROOT / "tests/delivery_proof/publication.py"], cwd=root,
                                    capture_output=True, text=True, timeout=10)
            with self.subTest(line=line):
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("unmodeled publication guard", result.stderr)

    def test_crash_boundary(self):
        for phase, status, expected in (("before", 73, (3, "initial")), ("after", 74, (4, "withdrawal"))):
            proc = subprocess.run([sys.executable, "-c", CRASH, ROOT / "scripts", self.path, phase,
                                   json.dumps(self.decision(4, True))], timeout=20)
            self.assertEqual(proc.returncode, status)
            self.assertEqual(self.row(), expected)
        with self.assertRaises(ValueError):
            advance(self.path, self.decision(4), "b"*64)

    def test_same_generation_and_recovery(self):
        with self.assertRaises(ValueError):
            advance(self.path, self.decision(2), "b"*64)
        advance(self.path, self.decision(3), "a"*64)
        advance(self.path, self.decision(3, True), "b"*64)
        for withdrawal in (False, True):
            with self.assertRaises(ValueError):
                advance(self.path, self.decision(3, withdrawal), "c"*64)
        advance(self.path, self.decision(4), "d"*64)
        self.assertEqual(self.row(), (4, "approval"))

    def test_persisted_histories(self):
        # Independent oracle: choose the highest committed generation, with
        # withdrawals taking precedence over approvals at the same generation.
        limit = 2**63 - 1
        events = [(3, "approval", "a"), (3, "withdrawal", "b"),
                  (limit, "approval", "c"), (limit, "withdrawal", "d"),
                  (limit, "approval", "e")]

        def priority(row):
            return row[0], {"initial": 0, "approval": 1, "withdrawal": 2}[row[1]]

        for number, history in enumerate(product(events, repeat=4)):
            path = self.path.with_name(f"history-{number}.db")
            initialize(path, self.target, 3)
            committed = [(3, "initial", "")]
            for generation, kind, tag in history:
                event = (generation, kind, tag*64)
                expected = max(committed, key=priority)
                allowed = event == expected or priority(event) > priority(expected)
                entry = self.decision(generation, kind == "withdrawal")
                if allowed:
                    advance(path, entry, tag*64)
                    committed.append(event)
                    expected = event
                else:
                    with self.assertRaisesRegex(ValueError, "stale or conflicting"):
                        advance(path, entry, tag*64)
                with closing(sqlite3.connect(path)) as db:
                    rows = db.execute("SELECT generation, kind, digest FROM current_decision").fetchall()
                self.assertEqual(rows, [expected], history)
            path.unlink()

    def test_concurrent_writers(self):
        def write(i):
            try:
                advance(self.path, self.decision(i, i == 30), f"{i:064x}")
            except ValueError as error:
                self.assertIn("stale", str(error))
        with ThreadPoolExecutor(8) as pool:
            list(pool.map(write, list(range(3, 31)) + list(range(29, 2, -1))))
        self.assertEqual(self.row(), (30, "withdrawal"))

    def test_wrong_target_or_expired(self):
        for change in (dict(target="windows-x64"), dict(expires=1)):
            with self.assertRaises(ValueError):
                advance(self.path, dict(self.decision(5, True), **change), "a"*64)
        self.assertEqual(self.row(), (3, "initial"))

    def test_corrupt_state(self):
        self.path.write_bytes(b"broken")
        with self.assertRaises(sqlite3.DatabaseError):
            advance(self.path, self.decision(5), "a"*64)
        self.assertEqual(self.path.read_bytes(), b"broken")


if __name__ == "__main__":
    unittest.main()
