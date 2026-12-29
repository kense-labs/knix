"""Compare full runs of the x86-64 basic, service, and workflow tests.

Concatenate the three JSONL result files for each machine. A missing or duplicate
case, different ELF or input hashes, or a failed assertion fails the gate.
With --with-extras append the supplemental JSONL to each input. The optional
workflow budgets cover compiler and database setup time. Short command P95
is measured independently by native_x64_latency.py.
"""
import argparse
import json
import math
import re
from pathlib import Path

REQUIRED = set("""
low words events shm sockets true false echo printf cat wc head sort uniq uname
bash-loop git-object sqlite-transaction gcc-target python-json python-pipe
postgres nginx redis node
""".split())

WORKFLOWS = {
    "git": "show show-disambiguated walk fsck archive clone-local clone push restore",
    "sqlite": "expression reopen integrity rollback commit verify-commit",
    "pg": "psql-version control single-sql",
    "compiler": "preprocess compile assemble link-from-assembled link-object link-two compile-two run-from-as run-native-result run-linked run-combined run-built",
    "python": "startup sqlite-extension subprocess async thread",
    "shell": "sort uniq count stat head ls env expand pipeline background",
}
REQUIRED.update(f"{name}/{case}" for name, cases in WORKFLOWS.items() for case in cases.split())


def read(path, backend):
    cases = {}
    for i, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        data = json.loads(line)
        if not isinstance(data, dict) or data.get("host") not in ("Linux", "Darwin", "Windows"):
            raise ValueError(f"{path}:{i} invalid host or result")
        key = data.get("test", data.get("service"))
        if "group" in data:
            key = f"{data['group']}/{data['case']}"
        if not isinstance(key, str) or not key or key in cases or data.get("backend") != backend:
            raise ValueError(f"{path}:{i} duplicate, unnamed, or wrong backend for {key}")
        cases[key] = data
    if not cases:
        raise ValueError(f"{path} is empty")
    for field in ("host", "host_arch", "knix_sha256"):
        if len({row.get(field) for row in cases.values()}) != 1:
            raise ValueError(f"{path} mixes {field} values")
    return cases


def check_pair(reference, targets):
    if len(targets) != 2 or {next(iter(t.values()))["host"] for t in targets} != {"Darwin", "Windows"}:
        raise ValueError("need exactly one macOS run and one Windows run")
    for group in [reference, *targets]:
        row = next(iter(group.values()))
        if row.get("host_arch") != "x86_64":
            raise ValueError(f"{row['host']} needs a native x86_64 host")
        if row["backend"] == "knix" and not re.fullmatch("[a-f0-9]{64}", row.get("knix_sha256", "")):
            raise ValueError("missing Knix executable digest")


def compare(reference, target, required=REQUIRED):
    reasons = {}
    for name in sorted(required | reference.keys() | target.keys()):
        if name not in reference or name not in target:
            reasons[name] = "missing case"
            continue
        ref, actual = reference[name], target[name]
        checksum = "input_sha256" if "group" in ref else "sha256"
        if ref.get("passed") is not True or ref.get("host") != "Linux" or type(ref.get("rc")) is not int:
            reasons[name] = "invalid native reference"
        elif not ref.get(checksum) or actual.get(checksum) != ref[checksum]:
            reasons[name] = checksum + " mismatch"
        elif ref.get("inputs") != actual.get("inputs"):
            reasons[name] = "input mismatch"
        elif actual.get("passed") is not True or type(actual.get("rc")) is not int or ref["rc"] != actual["rc"]:
            reasons[name] = "failed"
    return reasons


def workflow_budgets(target):
    errors = {}
    for key, limit, fields in (
        ("compiler/compile-and-run", 2, (("compiler/compile-two", "seconds"), ("compiler/run-built", "seconds"))),
        ("postgres/init", 30, (("postgres", "init_seconds"),)),
    ):
        times = [target.get(case, {}).get(field) for case, field in fields]
        if any(type(t) not in (float, int) or not math.isfinite(t) or t < 0 for t in times):
            errors[key] = "missing or invalid duration"
        elif sum(times) > limit:
            errors[key] = f"{sum(times):.3f}s exceeds {limit}s"
    return errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("knix", type=Path, nargs="+")
    parser.add_argument("--require-both", action="store_true",
                        help="require one native x86-64 host per OS and identified Knix binaries")
    parser.add_argument("--with-extras", action="store_true",
                        help="require the supplementary fixture results on every host")
    parser.add_argument("--workflow-budgets", action="store_true",
                        help="require compile/link/run within 2s and PostgreSQL init within 30s")
    args = parser.parse_args()
    required = REQUIRED.copy()
    if args.with_extras:
        from native_x64_supplementary import EXPECTED
        required.update(EXPECTED)
    try:
        reference = read(args.native, "native")
        targets = [read(path, "knix") for path in args.knix]
        if args.require_both:
            check_pair(reference, targets)
    except (KeyError, OSError, TypeError, ValueError) as exc:
        parser.error(str(exc))
    failed = False
    for path, target in zip(args.knix, targets):
        reasons = compare(reference, target, required)
        if args.workflow_budgets:
            reasons.update(workflow_budgets(target))
        print(json.dumps(dict(path=str(path), passed=not reasons, errors=reasons)))
        failed |= bool(reasons)
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
