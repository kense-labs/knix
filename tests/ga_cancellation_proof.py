"""Check the O36/O37 pilot cancellation predicate over all valid integer timeouts with Z3."""
import argparse
import ast
from hashlib import sha256
import json
from pathlib import Path
import subprocess

SOURCE = Path(__file__).with_name("ga_pilot.py")
SHAPE = '''def check_cancellation(row, mode, timeout):
    sent = row["kill_sent_ns"]
    elapsed = row["elapsed_ns"]
    require(hash_value(row["marker_sha256"]) and type(elapsed) is int and type(row["exit"]) is int
            and hash_value(row["stderr"]), "missing cancellation evidence")
    if mode == "native":
        require(row["exit"] == -9 and type(sent) is int and timeout * 10**6 <= sent <= elapsed,
                "native cancellation not confirmed")
    else:
        require(row["exit"] == 124 and sent is None and elapsed >= (timeout - 50) * 10**6
                and row["stderr"] == sha256(TIMEOUT_ERROR).hexdigest(),
                f"guest cancellation not confirmed (exit {row['exit']})")
'''
OPS = {ast.Lt: "<", ast.LtE: "<=", ast.Gt: ">", ast.GtE: ">=", ast.Eq: "="}


def int_const(node):
    if isinstance(node, ast.Constant) and type(node.value) is int:
        return node.value
    if (isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub)
            and isinstance(node.operand, ast.Constant) and type(node.operand.value) is int):
        return -node.operand.value
    raise ValueError("expected integer constant")


def scale_const(node):
    if (isinstance(node, ast.BinOp) and isinstance(node.op, ast.Pow)
            and int_const(node.left) == 10 and int_const(node.right) == 6):
        return 1000000
    raise ValueError("expected nanosecond scale 10**6")


def extract(raw):
    fn, = [f for f in ast.parse(raw).body if isinstance(f, ast.FunctionDef) and f.name == "check_cancellation"]
    if ast.get_docstring(fn) is not None:
        fn.body.pop(0)
    branch = fn.body[-1]
    if not (isinstance(branch, ast.If) and len(branch.body) == 1 and len(branch.orelse) == 1):
        raise ValueError("unsupported cancellation predicate")

    # Extract native branch: row["exit"] == N and type(sent) is int and timeout * 10**6 <op1> sent <op2> elapsed
    nat_req = branch.body[0].value
    nat_cond = nat_req.args[0]
    if not (isinstance(nat_cond, ast.BoolOp) and isinstance(nat_cond.op, ast.And) and len(nat_cond.values) == 3):
        raise ValueError("unsupported cancellation predicate")
    nat_exit_cmp, _, nat_time_cmp = nat_cond.values
    if not (isinstance(nat_exit_cmp, ast.Compare) and len(nat_exit_cmp.ops) == 1
            and isinstance(nat_exit_cmp.ops[0], ast.Eq)
            and isinstance(nat_time_cmp, ast.Compare) and len(nat_time_cmp.ops) == 2
            and all(type(op) in OPS for op in nat_time_cmp.ops)):
        raise ValueError("unsupported cancellation predicate")
    nat_exit = int_const(nat_exit_cmp.comparators[0])
    nat_scale = scale_const(nat_time_cmp.left.right)
    nat_op1, nat_op2 = OPS[type(nat_time_cmp.ops[0])], OPS[type(nat_time_cmp.ops[1])]

    # Extract guest branch: row["exit"] == G and sent is None and elapsed <op3> (timeout - M) * 10**6 and stderr == ...
    gst_req = branch.orelse[0].value
    gst_cond = gst_req.args[0]
    if not (isinstance(gst_cond, ast.BoolOp) and isinstance(gst_cond.op, ast.And) and len(gst_cond.values) == 4):
        raise ValueError("unsupported cancellation predicate")
    gst_exit_cmp, _, gst_time_cmp, _ = gst_cond.values
    if not (isinstance(gst_exit_cmp, ast.Compare) and len(gst_exit_cmp.ops) == 1
            and isinstance(gst_exit_cmp.ops[0], ast.Eq)
            and isinstance(gst_time_cmp, ast.Compare) and len(gst_time_cmp.ops) == 1
            and type(gst_time_cmp.ops[0]) in OPS):
        raise ValueError("unsupported cancellation predicate")
    gst_exit = int_const(gst_exit_cmp.comparators[0])
    gst_op = OPS[type(gst_time_cmp.ops[0])]
    rhs = gst_time_cmp.comparators[0]
    if not (isinstance(rhs, ast.BinOp) and isinstance(rhs.op, ast.Mult)
            and isinstance(rhs.left, ast.BinOp) and isinstance(rhs.left.op, ast.Sub)):
        raise ValueError("unsupported cancellation predicate")
    gst_margin = int_const(rhs.left.right)
    gst_scale = scale_const(rhs.right)

    # Normalize extracted constants/operators back to canonical SHAPE and verify exact structure.
    nat_exit_cmp.comparators[0] = ast.UnaryOp(op=ast.USub(), operand=ast.Constant(value=9))
    nat_time_cmp.ops[:] = [ast.LtE(), ast.LtE()]
    gst_exit_cmp.comparators[0] = ast.Constant(value=124)
    gst_time_cmp.ops[:] = [ast.GtE()]
    rhs.left.right = ast.Constant(value=50)
    if ast.dump(fn) != ast.dump(ast.parse(SHAPE).body[0]):
        raise ValueError("unsupported cancellation predicate")
    return dict(nat_exit=nat_exit, nat_scale=nat_scale, nat_op1=nat_op1, nat_op2=nat_op2,
                gst_exit=gst_exit, gst_margin=gst_margin, gst_scale=gst_scale, gst_op=gst_op)


def smt_int(value):
    return f"(- {-value})" if value < 0 else str(value)


def predicates(params):
    base = "(and marker_ok stderr_ok)"
    nat = (f"(and {base} (= exit_code {smt_int(params['nat_exit'])}) sent_is_int "
           f"({params['nat_op1']} (* timeout {params['nat_scale']}) sent) "
           f"({params['nat_op2']} sent elapsed))")
    gst = (f"(and {base} (= exit_code {smt_int(params['gst_exit'])}) (not sent_is_int) "
           f"({params['gst_op']} elapsed (* (- timeout {params['gst_margin']}) {params['gst_scale']})) "
           f"stderr_timeout)")
    return nat, gst


def obligations(raw):
    params = extract(raw)
    nat, gst = predicates(params)
    pre = (
        "(set-logic QF_LIA)\n"
        "(declare-const timeout Int)\n"
        "(declare-const elapsed Int)\n"
        "(declare-const sent Int)\n"
        "(declare-const exit_code Int)\n"
        "(declare-const marker_ok Bool)\n"
        "(declare-const stderr_ok Bool)\n"
        "(declare-const stderr_timeout Bool)\n"
        "(declare-const sent_is_int Bool)\n"
        "(assert (<= 100 timeout))\n"
        "(assert (<= timeout 259290000))\n"
        "(assert (=> stderr_timeout stderr_ok))\n"
    )
    spec_nat = ("(and marker_ok stderr_ok (= exit_code (- 9)) sent_is_int "
                "(<= (* timeout 1000000) sent) (<= sent elapsed))")
    spec_gst = ("(and marker_ok stderr_timeout (= exit_code 124) (not sent_is_int) "
                "(>= elapsed (* (- timeout 50) 1000000)))")

    for key, claim in (
            ("native-exact", f"(= {nat} {spec_nat})"),
            ("guest-exact", f"(= {gst} {spec_gst})"),
            ("native-positive-elapsed", f"(=> {nat} (and (>= sent 100000000) (>= elapsed 100000000)))"),
            ("guest-positive-elapsed", f"(=> {gst} (>= elapsed 50000000))"),
            ("mode-disjoint", f"(not (and {nat} {gst}))")):
        yield key, pre + f"(assert (not {claim}))\n(check-sat)\n", "unsat"

    # Planted mutants on actual source bytes with explicit boundary witnesses.
    mutants = (
        ("native-boundary", b"timeout * 10**6 <= sent <= elapsed", b"timeout * 10**6 < sent <= elapsed",
         "nat", "(assert (= timeout 100))\n(assert (= sent 100000000))\n(assert (= elapsed 100000000))\n"
                "(assert (= exit_code (- 9)))\n(assert sent_is_int)\n(assert marker_ok)\n(assert stderr_ok)\n"),
        ("post-exit-kill", b"timeout * 10**6 <= sent <= elapsed", b"timeout * 10**6 <= sent >= elapsed",
         "nat", "(assert (= timeout 100))\n(assert (= sent 100000001))\n(assert (= elapsed 100000000))\n"
                "(assert (= exit_code (- 9)))\n(assert sent_is_int)\n(assert marker_ok)\n(assert stderr_ok)\n"),
        ("guest-early-margin", b"(timeout - 50) * 10**6", b"(timeout - 51) * 10**6",
         "gst", "(assert (= timeout 100))\n(assert (= elapsed 49000000))\n"
                "(assert (= exit_code 124))\n(assert (not sent_is_int))\n(assert marker_ok)\n(assert stderr_timeout)\n"),
        ("guest-exit-125", b'row["exit"] == 124', b'row["exit"] == 125',
         "gst", "(assert (= timeout 100))\n(assert (= elapsed 100000000))\n"
                "(assert (= exit_code 125))\n(assert (not sent_is_int))\n(assert marker_ok)\n(assert stderr_timeout)\n"),
    )
    for key, old, new, which, witness in mutants:
        if raw.count(old) != 1:
            raise ValueError("changed mutation site " + key)
        w_nat, w_gst = predicates(extract(raw.replace(old, new)))
        expr, ref = (w_nat, spec_nat) if which == "nat" else (w_gst, spec_gst)
        yield key, pre + witness + f"(assert (not (= {expr} {ref})))\n(check-sat)\n", "sat"


def expected_report(solver_hash):
    raw = SOURCE.read_bytes()
    return dict(
        source_sha256=sha256(raw).hexdigest(),
        checker_sha256=sha256(Path(__file__).read_bytes()).hexdigest(),
        solver_sha256=solver_hash,
        cases={name: dict(query_sha256=sha256(query.encode()).hexdigest(), response=answer)
               for name, query, answer in obligations(raw)},
    )


def validate(report, arithmetic):
    if report != expected_report(arithmetic["solver_sha256"]):
        raise ValueError("cancellation proof mismatch")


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
