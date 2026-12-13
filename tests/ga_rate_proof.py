"""Check the fractional throughput adapter against exact rational rates with Z3."""
import argparse
import ast
import json
from pathlib import Path
import subprocess

from ga_arithmetic_proof import SOURCE, queries, sha

CHECK = SOURCE.parents[1] / "scripts/ga_check.py"


def obligations(source):
    module = ast.parse(source)
    function, = [n for n in module.body if isinstance(n, ast.FunctionDef) and n.name == "performance"]
    call, = [n for n in ast.walk(function) if isinstance(n, ast.Call) and
             isinstance(n.func, ast.Name) and n.func.id == "throughput_ok"]
    expected = ast.parse('throughput_ok(row["jobs"] * rate["seconds"], row["wall_ns"], rate["jobs"])',
                         mode="eval").body
    if ast.dump(call) != ast.dump(expected):
        raise ValueError("different fractional throughput adapter")
    prelude = queries(SOURCE.read_bytes())["throughput"].split("(assert (not", 1)[0]
    prelude += "(declare-const seconds Int)\n(assert (> seconds 0))\n"
    actual = "(throughput_ok (* jobs seconds) wall rate)"
    # Prove the product comparison on integers and the division identity on
    # positive reals separately, avoiding mixed nonlinear integer/real search.
    reference = "(>= (* 1000000000 jobs seconds) (* rate wall))"
    real = "".join(f"(declare-const {k} Real)\n(assert (> {k} 0))\n"
                   for k in ("jobs", "seconds", "wall", "rate"))
    division = "(>= (/ (* 1000000000 jobs) wall) (/ rate seconds))"
    yield "division", real + f"(assert (not (= {reference} {division})))\n(check-sat-using qfnra-nlsat)\n", "unsat"
    for name, expr in (("rate", actual), ("omitted-period", "(throughput_ok jobs wall rate)")):
        query = prelude + f"(assert (not (= {expr} {reference})))\n"
        if name == "omitted-period":
            query += "(assert (= jobs 1))\n(assert (= wall 3000000000))\n(assert (= rate 1))\n(assert (= seconds 3))\n"
        yield name, query + "(check-sat)\n", "unsat" if name == "rate" else "sat"


def validate(report, arithmetic):
    if (report["checker_sha256"] != sha(Path(__file__).read_bytes())
            or report["solver_sha256"] != arithmetic["solver_sha256"]):
        raise ValueError("wrong fractional proof inputs")
    expected = {key: dict(query_sha256=sha(query.encode()), response=answer)
                for key, query, answer in obligations(CHECK.read_bytes())}
    if report["cases"] != expected:
        raise ValueError("fractional rate proof mismatch")


def solve(solver, dest):
    report = dict(checker_sha256=sha(Path(__file__).read_bytes()), solver_sha256=sha(solver.read_bytes()), cases={})
    for key, query, expected in obligations(CHECK.read_bytes()):
        p = subprocess.run([solver, "-in"], input=query, capture_output=True, text=True, timeout=30, check=True)
        if p.stderr or p.stdout.strip() != expected:
            raise ValueError((key, p.stdout, p.stderr))
        report["cases"][key] = dict(query_sha256=sha(query.encode()), response=expected)
        print(key, expected)
    validate(report, json.loads(dest.with_name("slo-proof.json").read_bytes()))
    with dest.open("x") as output:
        print(json.dumps(report, indent=2, sort_keys=True), file=output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dest", type=Path)
    parser.add_argument("--z3", type=Path, required=True)
    args = parser.parse_args()
    solve(args.z3.resolve(strict=True), args.dest)
