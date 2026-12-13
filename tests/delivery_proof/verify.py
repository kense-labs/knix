"""Check the SQLite update mapping and verify the delivery predicate and history invariant."""
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

source = Path("scripts/delivery_state.py")
harness = Path(__file__).with_name("state.c")
out = Path("build/delivery-proof")
out.mkdir(parents=True, exist_ok=True)
(out / "report.json").unlink(missing_ok=True)
module = ast.parse(source.read_bytes())
# The C transition models these exact guard arguments and column bindings.
# Validation up to the guard and SQLite atomicity remain assumptions.
advance, = [s for s in module.body if isinstance(s, ast.FunctionDef) and s.name == "advance"]
tail = ast.parse("""
if not permitted(previous, generation, digest == old, kind == "initial", kind == "withdrawal", withdrawal):
    raise ValueError("stale or conflicting decision")
db.execute("UPDATE current_decision SET generation=?, kind=?, digest=? WHERE id=1",
           (generation, "withdrawal" if withdrawal else "approval", digest))
""").body
transaction = advance.body[-1]
if (not isinstance(transaction, ast.With) or
        list(map(ast.dump, transaction.body[-2:])) != list(map(ast.dump, tail))):
    raise ValueError("unmodeled decision guard or persistence mapping")
fn, = [s for s in module.body
       if isinstance(s, ast.FunctionDef) and s.name == "permitted"]
args = fn.args
names = ["previous", "generation", "same", "initial", "revoked", "withdrawal"]
if ([a.arg for a in args.args] != names or args.posonlyargs or args.kwonlyargs or args.defaults
        or args.vararg or args.kwarg or fn.decorator_list):
    raise ValueError("unexpected predicate signature")


def expr(node):
    if isinstance(node, ast.Name) and node.id in names[2:]:
        return node.id
    if isinstance(node, ast.Constant) and type(node.value) is bool:
        return str(int(node.value))
    if isinstance(node, ast.Compare) and len(node.ops) == 1:
        a, b = node.left, node.comparators[0]
        if isinstance(a, ast.Name) and isinstance(b, ast.Name) and {a.id, b.id} == set(names[:2]):
            op = {ast.Lt: "<", ast.Gt: ">", ast.Eq: "=="}[type(node.ops[0])]
            return f"({a.id} {op} {b.id})"
    if isinstance(node, ast.BoolOp):
        op = {ast.And: " && ", ast.Or: " || "}[type(node.op)]
        return "(" + op.join(map(expr, node.values)) + ")"
    raise ValueError(ast.dump(node))


def statement(node):
    if isinstance(node, ast.Return):
        return "return " + expr(node.value) + ";"
    if isinstance(node, ast.If) and not node.orelse:
        return "if (" + expr(node.test) + ") { " + " ".join(map(statement, node.body)) + " }"
    raise ValueError(ast.dump(node))


if not isinstance(fn.body[-1], ast.Return):
    raise ValueError("missing unconditional return")
model = "\n".join(map(statement, fn.body)) + "\n"
(out / "decision.h").write_text(model)
bad = out / "negative"
bad.mkdir(exist_ok=True)
mutant = model.replace("return 0;", "return 1;", 1)
if mutant == model:
    raise ValueError("mutation failed")
(bad / "decision.h").write_text(mutant)
lost = out / "lost-withdrawal"
lost.mkdir(exist_ok=True)
(lost / "decision.h").write_text(model)
original = harness.read_text()
altered = original.replace("write ? withdrawal : revoked", "write ? 0 : revoked")
if altered == original:
    raise ValueError("withdrawal mutation failed")
(lost / "state.c").write_text(altered)
for phase, flags, code, marker in (
        ("proof", [], 0, "VERIFICATION SUCCESSFUL"),
        ("cover", ["-DWITNESSES", "--cover", "cover"], 0, "** 10 of 10 covered (100.0%)"),
        ("negative", [], 10, "older decisions never accepted: FAILURE"),
        ("lost-withdrawal", [], 10, "withdrawal history preserved: FAILURE")):
    target = lost / "state.c" if phase == "lost-withdrawal" else harness
    cmd = [os.environ.get("CBMC", "cbmc"), str(target), "-I", str(bad if phase == "negative" else out),
           "--function", "check_state", "--drop-unused-functions", *flags]
    result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    (out / (phase + ".log")).write_text(result.stdout)
    if result.returncode != code or marker not in result.stdout:
        raise RuntimeError(result.stdout[-1200:])
    if phase == "proof":
        count, = re.findall(r"^\*\* 0 of (\d+) failed ", result.stdout, re.M)
        version = result.stdout.splitlines()[0]
    print(marker)
files = [source, harness, Path(__file__), out / "decision.h"]
report = dict(tool=version, checks=int(count), reachable=10, lost_withdrawal="counterexample", replay="counterexample",
              sha256={p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in files})
(out / "report.json").write_text(json.dumps(report, indent=2) + "\n")
