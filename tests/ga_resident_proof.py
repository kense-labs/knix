"""Verify the resident RSS median indices and strict growth limits with Z3."""
import argparse
import ast
import json
from pathlib import Path
import subprocess

from ga_arithmetic_proof import expression, sha

SOURCE = Path(__file__).with_name("resident_rss.py")


def obligations(raw):
    module = ast.parse(raw)
    functions = {f.name: f for f in module.body if isinstance(f, ast.FunctionDef)}
    median = functions["median_twice"]
    limit = functions["excessive"]
    # Translate the two actual subscripts. Check the surrounding Python operations
    # against the expected shape before assuming a sorted, nonempty array.
    expected = ast.parse('''def median_twice(values):
    data = sorted(values)
    n = len(data)
    if not n:
        raise ValueError("empty RSS window")
    return data[0] + data[0]
''').body[0]
    indices = []
    for item in (median.body[-1].value.left, median.body[-1].value.right):
        indices.append(expression(item.slice, ("n",)))
        item.slice = ast.Constant(0)
    if ast.dump(median) != ast.dump(expected):
        raise ValueError("different median implementation")
    lhs, rhs = indices
    prelude = "(declare-const n Int)\n(assert (> n 0))\n"
    for name, claim in (
            ("bounds", f"(and (<= 0 {lhs}) (<= {lhs} {rhs}) (< {rhs} n))"),
            ("odd", f"(=> (= (mod n 2) 1) (and (= {lhs} {rhs}) (= (+ (* 2 {lhs}) 1) n)))"),
            ("even", f"(=> (= (mod n 2) 0) (and (= (+ {lhs} 1) {rhs}) (= (* 2 {rhs}) n)))")):
        yield name, prelude + f"(assert (not {claim}))\n(check-sat)\n", "unsat"

    body = limit.body[0].value
    if not isinstance(body, ast.BoolOp) or not isinstance(body.op, ast.And) or len(body.values) != 2:
        raise ValueError("expected two simultaneous limits")
    checks = [expression(item, ("before", "after")) for item in body.values]
    limit.body[0].value = ast.Constant(True)
    if ast.dump(limit) != ast.dump(ast.parse("def excessive(before, after): return True").body[0]):
        raise ValueError("different threshold implementation")
    prelude = """(declare-const before Int)
(declare-const after Int)
(assert (> before 0))
(assert (> after 0))
(define-fun base () Real (/ (to_real before) 2))
(define-fun growth () Real (- (/ (to_real after) 2) base))
(define-fun reject () Bool (and (> growth 8388608) (> growth (/ base 10))))
"""
    a, b = checks
    for name, formula, result in (
            ("growth", f"(and {a} {b})", "unsat"),
            ("either-limit", f"(or {a} {b})", "sat"),
            ("absolute-equality", f"(and {a.replace('(> ', '(>= ')} {b})", "sat"),
            ("relative-equality", f"(and {a} {b.replace('(> ', '(>= ')})", "sat")):
        yield name, prelude + f"(assert (not (= reject {formula})))\n(check-sat)\n", result


def expected_report(solver_hash):
    raw = SOURCE.read_bytes()
    cases = {name: dict(query_sha256=sha(query.encode()), response=answer)
             for name, query, answer in obligations(raw)}
    return dict(source_sha256=sha(raw), checker_sha256=sha(Path(__file__).read_bytes()),
                translator_sha256=sha(SOURCE.with_name("ga_arithmetic_proof.py").read_bytes()),
                solver_sha256=solver_hash, cases=cases)


def validate(report, arithmetic):
    if report != expected_report(arithmetic["solver_sha256"]):
        raise ValueError("resident RSS proof mismatch")


def solve(solver, dest):
    report = expected_report(sha(solver.read_bytes()))
    for name, query, answer in obligations(SOURCE.read_bytes()):
        proc = subprocess.run([solver, "-in"], input=query, capture_output=True, text=True,
                              timeout=30, check=True)
        if proc.stderr or proc.stdout.strip() != answer:
            raise ValueError((name, proc.stdout, proc.stderr))
        print(name, answer)
    with dest.open("x") as out:
        print(json.dumps(report, indent=2, sort_keys=True), file=out)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dest", type=Path)
    parser.add_argument("--z3", type=Path, required=True)
    args = parser.parse_args()
    solve(args.z3.resolve(strict=True), args.dest)
