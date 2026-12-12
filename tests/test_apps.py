import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from apps import Applications, CASES


class AppTests(unittest.TestCase):
    @patch("apps.shutil.which", return_value=None)
    def test_missing_sqlite(self, which):
        with TemporaryDirectory() as work:
            path = Path(work) / "results.json"
            for strict in (False, True):
                apps = Applications(path, strict)
                for name, cases in CASES.items():
                    if name != "SQLite":
                        for case in cases.split():
                            apps.record(name, case, "PASS")
                if strict:
                    with self.assertRaisesRegex(RuntimeError, "SQLite/sqlite3"):
                        apps.finish()
                else:
                    apps.finish()
                self.assertEqual(json.loads(path.read_text())["SQLite"]["sqlite3"],
                                 dict(status="SKIP", reason="sqlite3 unavailable"))

    def test_failure_preserved(self):
        with TemporaryDirectory() as work:
            apps = Applications(Path(work) / "results.json", True)
            with self.assertRaises(AssertionError), apps.case("Git", "fsck"):
                raise AssertionError("bad object")
            self.assertEqual(json.loads(apps.path.read_text())["Git"]["fsck"]["status"], "FAIL")


if __name__ == "__main__":
    unittest.main(buffer=True)
