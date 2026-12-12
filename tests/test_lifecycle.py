"""Deliberately reject a real exit to exercise failure reporting."""
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

import o23_lifecycle as suite


if __name__ == "__main__":
    original = suite.expected_exit
    with TemporaryDirectory() as tmp:
        report = Path(tmp) / "failure.jsonl"
        sys.argv.extend(["--report", str(report)])
        with patch.object(suite, "expected_exit", lambda case: 43 if case == "exit" else original(case)):
            try:
                suite.main()
            except AssertionError:
                row = json.loads(report.read_text().splitlines()[-1])
                assert row["status"] == "FAIL" and row["case"] == "exit", row
                assert row["exit"] == 42 and row["workers_checked"] > 0, row
                assert "43" in row["error"], row
                print("Expected mismatch recorded after worker teardown")
            else:
                raise AssertionError("unexpected success")
