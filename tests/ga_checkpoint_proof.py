"""Check the O34 progression predicate over six nonnegative integer byte counts."""
import argparse
import ast
from hashlib import sha256
import json
from pathlib import Path
import subprocess

SOURCE = Path(__file__).with_name("stability_pair.py")
# Only the two comparisons may vary. Check all loops, keys, type guards,
# accumulator updates and final acceptance before translating their operators.
SHAPE = '''def check_advance(previous, current):
    progressed = False
    for mode in ("standard", "exclusive"):
        before, after = previous[mode]["logs"], current[mode]["logs"]
        for name in ("repeat", "resident", "endurance"):
            first, last = before[name]["bytes"], after[name]["bytes"]
            require(type(first) is int and type(last) is int and first <= last, "reversed checkpoint")
            progressed |= last > first
    require(progressed, "checkpoint has no new samples")
'''


def operators(raw):
    fn, = [f for f in ast.parse(raw).body if isinstance(f, ast.FunctionDef) and f.name == "check_advance"]
    if ast.get_docstring(fn) is not None:
        fn.body.pop(0)
    ops = {ast.Lt: "<", ast.LtE: "<=", ast.Gt: ">", ast.GtE: ">=", ast.Eq: "="}
    result = {}
    for node in ast.walk(fn):
        if isinstance(node, ast.Compare) and isinstance(node.left, ast.Name) and len(node.ops) == 1:
            if node.left.id in ("first", "last") and type(node.ops[0]) in ops:
                result[node.left.id] = ops[type(node.ops[0])]
                node.ops[0] = ast.LtE() if node.left.id == "first" else ast.Gt()
    if ast.dump(fn) != ast.dump(ast.parse(SHAPE).body[0]):
        raise ValueError("unsupported checkpoint predicate")
    return result["first"], result["last"]


def step(a, b, ops):
    order, advance = ops
    checks = " ".join(f"({order} {a}{i} {b}{i})" for i in range(6))
    changes = " ".join(f"({advance} {b}{i} {a}{i})" for i in range(6))
    return f"(and {checks} (or {changes}))"


def obligations(raw):
    ops = operators(raw)
    pre = "(set-logic QF_LIA)\n" + "".join(
        f"(declare-const {x}{i} Int)\n(assert (>= {x}{i} 0))\n" for x in "abc" for i in range(6))
    ab, bc, ac = (step(a, b, ops) for a, b in ("ab", "bc", "ac"))
    # Independent specification: all increments nonnegative, total increase at least one byte.
    delta = [f"(- b{i} a{i})" for i in range(6)]
    spec = "(and " + " ".join(f"(>= {d} 0)" for d in delta) + f" (>= (+ {' '.join(delta)}) 1))"
    for key, claim in (
            ("exact", f"(= {ab} {spec})"),
            ("irreflexive", f"(not {step('a', 'a', ops)})"),
            ("transitive", f"(=> (and {ab} {bc}) {ac})"),
            ("two-step-growth", f"(=> (and {ab} {bc}) (>= (+ {' '.join(f'(- c{i} a{i})' for i in range(6))}) 2))")):
        yield key, pre + f"(assert (not {claim}))\n(check-sat)\n", "unsat"
    # Fixed witnesses: repeat a checkpoint, require every log to grow, allow regression.
    for key, old, new, values in (
            ("duplicate", b"last > first", b"last >= first", [1]*6),
            ("finished-log", b"first <= last", b"first < last", [2, 1, 1, 1, 1, 1]),
            ("regression", b"first <= last", b"first >= last", [0, 1, 1, 1, 1, 1])):
        changed = raw.replace(old, new)
        if key == "regression":
            changed = changed.replace(b"last > first", b"last < first")
        wrong = step("a", "b", operators(changed))
        witness = "".join(f"(assert (= a{i} 1))\n(assert (= b{i} {v}))\n" for i, v in enumerate(values))
        yield key, pre + witness + f"(assert (not (= {wrong} {spec})))\n(check-sat)\n", "sat"


def expected_report(solver_hash):
    raw = SOURCE.read_bytes()
    return dict(source_sha256=sha256(raw).hexdigest(), checker_sha256=sha256(Path(__file__).read_bytes()).hexdigest(),
                solver_sha256=solver_hash, cases={name: dict(query_sha256=sha256(query.encode()).hexdigest(),
                response=answer) for name, query, answer in obligations(raw)})


def validate(report, arithmetic):
    if report != expected_report(arithmetic["solver_sha256"]):
        raise ValueError("checkpoint proof mismatch")


def solve(solver, dest):
    report = expected_report(sha256(solver.read_bytes()).hexdigest())
    validate(report, json.loads(dest.with_name("slo-proof.json").read_bytes()))
    for name, query, expected in obligations(SOURCE.read_bytes()):
        p = subprocess.run([solver, "-in"], input=query, text=True, capture_output=True, timeout=30)
        if p.returncode or p.stderr or p.stdout.strip() != expected:
            raise ValueError((name, p.stdout, p.stderr))
        print(name, expected)
    with dest.open("x") as out:
        print(json.dumps(report, indent=2, sort_keys=True), file=out)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dest", type=Path)
    parser.add_argument("--z3", type=Path, required=True)
    args = parser.parse_args()
    solve(args.z3.resolve(strict=True), args.dest)
