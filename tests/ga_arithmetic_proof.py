"""Translate the actual SLO arithmetic to SMT integers and check the defining inequalities."""
import argparse
import ast
import hashlib
import json
import re
from pathlib import Path
import shutil
import subprocess

SOURCE = Path(__file__).with_name("ga_arithmetic.py")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def expression(node, names):
    if isinstance(node, ast.Name) and node.id in names:
        return node.id
    if isinstance(node, ast.Constant) and type(node.value) is int and node.value > 0:
        return str(node.value)
    if isinstance(node, ast.BinOp):
        op = {ast.Add: "+", ast.Sub: "-", ast.Mult: "*", ast.FloorDiv: "div"}[type(node.op)]
        if op == "div" and not isinstance(node.right, ast.Constant):
            raise ValueError("positive literal divisor required")
        left, right = node.left, node.right
    elif isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.ops[0], (ast.GtE, ast.Gt)):
        op = ">=" if isinstance(node.ops[0], ast.GtE) else ">"
        left, right = node.left, node.comparators[0]
    else:
        raise ValueError("unsupported arithmetic")
    return f"({op} {expression(left, names)} {expression(right, names)})"


def queries(raw):
    doc, *functions = ast.parse(raw).body
    if not (isinstance(doc, ast.Expr) and isinstance(doc.value, ast.Constant) and type(doc.value.value) is str):
        raise ValueError("unexpected module")
    signature = {"rank_index": ("size", "percentile"), "recovery_ms": ("elapsed_ns",),
                 "throughput_ok": ("jobs", "wall_ns", "min_jobs_sec")}
    if [f.name for f in functions] != list(signature):
        raise ValueError("unexpected functions")
    definitions = []
    for f in functions:
        args = signature[f.name]
        if not (isinstance(f, ast.FunctionDef) and not f.decorator_list and len(f.body) == 1
                and isinstance(f.body[0], ast.Return) and tuple(a.arg for a in f.args.args) == args
                and not (f.args.vararg or f.args.kwarg or f.args.kwonlyargs or f.args.posonlyargs or f.args.defaults)):
            raise ValueError("expected pure integer function")
        params = " ".join(f"({name} Int)" for name in args)
        result = "Bool" if f.name == "throughput_ok" else "Int"
        definitions.append(f"(define-fun {f.name} ({params}) {result} {expression(f.body[0].value, args)})")
    prelude = "\n".join(definitions) + "\n"
    for name in ("n", "jobs", "wall", "rate"):
        prelude += f"(declare-const {name} Int)\n(assert (> {name} 0))\n"
    claims = {}
    for p in (50, 95, 99):
        claims["p" + str(p)] = (f"(let ((i (rank_index n {p}))) (and (<= 0 i) (< i n) "
                                f"(< (* 100 i) (* {p} n)) (<= (* {p} n) (* 100 (+ i 1)))))")
    claims["recovery"] = ("(let ((m (recovery_ms n))) (and (< (* 1000000 (- m 1)) n) "
                           "(<= n (* 1000000 m))))")
    claims["throughput"] = ("(= (throughput_ok jobs wall rate) "
                             "(>= (/ (to_real jobs) (/ (to_real wall) 1000000000.0)) (to_real rate)))")
    return {name: prelude + f"(assert (not {claim}))\n(check-sat)\n" for name, claim in claims.items()}


def obligations(raw):
    for name, query in queries(raw).items():
        yield name, query, "unsat"
    for before, after, case in ((b"+ 99)", b"+ 98)", "p99"), (b"+ 999999)", b"+ 999998)", "recovery"),
                                (b" >= ", b" > ", "throughput")):
        if raw.count(before) != 1:
            raise ValueError("changed mutation site")
        yield case + "-control", queries(raw.replace(before, after))[case] + "(get-model)\n", "sat"


def validate(report):
    raw = SOURCE.read_bytes()
    if (report["source_sha256"] != sha(raw) or report["checker_sha256"] != sha(Path(__file__).read_bytes())
            or not report["version"].startswith("Z3 version ")
            or not re.fullmatch("[0-9a-f]{64}", report["solver_sha256"])):
        raise ValueError("different arithmetic inputs")
    queries = list(obligations(raw))
    if set(report["cases"]) != {key for key, _, _ in queries}:
        raise ValueError("missing arithmetic proof")
    for name, query, expected in queries:
        case = report["cases"][name]
        answer = case["response"]
        if case["query_sha256"] != sha(query.encode()) or answer.splitlines()[:1] != [expected]:
            raise ValueError("unexpected arithmetic result " + name)
        if expected == "unsat":
            if answer.strip() != "unsat":
                raise ValueError("unexpected solver output")
            continue
        # Replay each solver witness against the intentionally changed formula.
        model = {k: int(v) for k, v in re.findall(r"\(define-fun (n|jobs|wall|rate) \(\) Int\s+(\d+)\)", answer)}
        if name == "throughput-control":
            jobs, wall, rate = (model[key] for key in ("jobs", "wall", "rate"))
            wrong = min(jobs, wall, rate) > 0 and jobs * 10**9 == wall * rate
        else:
            n = model["n"]
            amount, scale = (99 * n, 100) if name == "p99-control" else (n, 1000000)
            wrong = n > 0 and ((amount + scale - 2) // scale) * scale < amount
        if not wrong:
            raise ValueError("invalid arithmetic witness " + name)


def solve(solver, dest):
    raw = SOURCE.read_bytes()
    result = dict(source_sha256=sha(raw), checker_sha256=sha(Path(__file__).read_bytes()),
                  solver_sha256=sha(solver.read_bytes()), version=subprocess.check_output([solver, "--version"], text=True).strip(),
                  cases={})
    for name, query, expected in obligations(raw):
        p = subprocess.run([solver, "-in"], input=query, capture_output=True, text=True, timeout=30)
        if p.returncode or p.stderr or p.stdout.splitlines()[:1] != [expected]:
            raise ValueError((name, p.stdout, p.stderr))
        result["cases"][name] = dict(query_sha256=sha(query.encode()), response=p.stdout)
        print(name, expected, flush=True)
    validate(result)
    with dest.open("x") as out:
        print(json.dumps(result, sort_keys=True, indent=2), file=out)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dest", type=Path)
    parser.add_argument("--z3", default="z3")
    args = parser.parse_args()
    solve(Path(shutil.which(args.z3) or args.z3).resolve(strict=True), args.dest)
