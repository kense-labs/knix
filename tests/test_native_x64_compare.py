"""The release gate must not substitute Rosetta or combine builds."""
import json
from pathlib import Path
import tempfile
import unittest

from native_x64_compare import REQUIRED, check_pair, compare, read, workflow_budgets
from native_x64_supplementary import EXPECTED


class MatrixTests(unittest.TestCase):
    def setUp(self):
        self.linux = {"host": "Linux", "backend": "native", "host_arch": "x86_64",
                      "passed": True, "rc": 0, "sha256": "1" * 64}
        self.windows = dict(self.linux, host="Windows", backend="knix", knix_sha256="2" * 64)
        self.mac = dict(self.windows, host="Darwin", knix_sha256="3" * 64)

    def test_requires_each_native_host(self):
        def check(*targets):
            check_pair({"low": self.linux}, [{"low": target} for target in targets])
        check(self.windows, self.mac)
        with self.assertRaises(ValueError):
            check(self.windows, dict(self.mac, host_arch="arm64"))
        with self.assertRaises(ValueError):
            check(self.windows, self.windows)
        with self.assertRaises(ValueError):
            check(self.mac)
        with self.assertRaises(ValueError):
            check(self.windows, dict(self.mac, knix_sha256=""))

    def test_file_must_belong_to_one_build(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "log"
            for change in ({"knix_sha256": "4" * 64}, {"host": "Darwin"},
                           {"host_arch": "arm64"}, {"test": "low"}):
                rows = [dict(self.windows, test="low"), dict(self.windows, test="cat")]
                rows[1].update(change)
                path.write_text("".join(json.dumps(r) + "\n" for r in rows))
                with self.assertRaises(ValueError):
                    read(path, "knix")

    def test_reference_inputs_and_exit_status(self):
        self.assertEqual(len(REQUIRED), 70)
        reference = {key: self.linux.copy() for key in REQUIRED}
        target = {key: self.windows.copy() for key in REQUIRED}
        self.assertEqual(compare(reference, target), {})
        reference["cat"]["passed"] = False
        del target["wc"]
        target["low"]["sha256"] = "5" * 64
        target["false"]["rc"] = 1
        del target["true"]["rc"]
        self.assertEqual(set(compare(reference, target)), {"cat", "wc", "low", "false", "true"})

    def test_supplementary_cases_missing_on_every_machine(self):
        reference = {key: self.linux for key in REQUIRED}
        target = {key: self.windows for key in REQUIRED}
        self.assertEqual(len(EXPECTED), 9)
        self.assertEqual(set(compare(reference, target, REQUIRED | EXPECTED.keys())), set(EXPECTED))

    def test_workflow_budgets_include_running_the_result(self):
        target = {"compiler/compile-two": {"seconds": 1.75},
                  "compiler/run-built": {"seconds": .25}, "postgres": {"init_seconds": 30}}
        self.assertEqual(workflow_budgets(target), {})
        target["compiler/run-built"]["seconds"] = .251
        target["postgres"]["init_seconds"] = 30.001
        for row in (target, {}, {"postgres": {"init_seconds": float("nan")}},
                    {"postgres": {"init_seconds": True}}):
            self.assertEqual(set(workflow_budgets(row)), {"compiler/compile-and-run", "postgres/init"})


if __name__ == "__main__":
    unittest.main()
