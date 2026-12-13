"""Check publication guard bindings and compose the extracted decision model with atomic rename."""
import ast
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

source = Path("scripts/delivery.py")
harness = Path(__file__).with_suffix(".c")
out = Path("build/delivery-proof")
out.mkdir(parents=True, exist_ok=True)
report = out / "publication.json"
report.unlink(missing_ok=True)
module = ast.parse(source.read_bytes())


def function(name):
    node, = [s for s in module.body if isinstance(s, ast.FunctionDef) and s.name == name]
    return node


def match(nodes, spec):
    if list(map(ast.dump, nodes)) != list(map(ast.dump, ast.parse(spec).body)):
        raise ValueError("unmodeled publication guard or transaction")


match([function("require_current")], """
def require_current(db, entry, digest):
    if db.execute("PRAGMA user_version").fetchone() != (1,):
        raise ValueError("unsupported delivery state")
    rows = db.execute("SELECT target, generation, kind, digest FROM current_decision WHERE id=1").fetchall()
    if rows != [(entry["target"], entry["generation"], "approval", digest)]:
        raise ValueError("superseded staging approval")
    if time.time() >= entry["expires"]:
        raise ValueError("expired staging approval")
""")
stage = function("stage_verified")
match(stage.body[-1].body[-3:], """
with zipfile.ZipFile(io.BytesIO(data)) as bundle:
    for name in bundle.namelist():
        path = staged / name
        content = bundle.read(name)
        with path.open("xb") as stream:
            stream.write(content)
            stream.flush()
            if os.name != "nt":
                os.fchmod(stream.fileno(), staged_mode(name))
            os.fsync(stream.fileno())
        if path.read_bytes() != content:
            raise ValueError("staged file mismatch")
sync_directory(staged)
with transaction(state) as db:
    require_current(db, entry, digest)
    publish_new(staged, destination)
    try:
        sync_directory(destination.parent)
        sync_directory(staged.parent)
    except OSError as error:
        raise OSError("published directory visible but sync failed, use --check-staged") from error
""")
calls = [node for node in ast.walk(module) if isinstance(node, ast.Name) and node.id == "publish_new"]
if len(calls) != 1:
    raise ValueError("unexpected publication site")
check = function("check_staged").body[-1]
if not isinstance(check, ast.With) or ast.unparse(check.items[0].context_expr) != "transaction(state)":
    raise ValueError("missing recovery transaction")
for node in (check.body[0], check.body[-1]):
    match([node], "require_current(db, entry, digest)")

# Regenerate decision.h and rerun its own checks rather than trusting a stale header.
verify = Path(__file__).with_name("verify.py")
subprocess.run([sys.executable, verify], check=True)
bad = out / "unchecked.c"
model = harness.read_text()
mutant = model.replace("approved && digest_matches", "1", 1)
if mutant == model:
    raise ValueError("mutation failed")
bad.write_text(mutant)
unsynced = out / "unsynced.c"
unsynced.write_text(model.replace("visible && parent_sync && !crash_after", "visible && !crash_after", 1))
for case, path, flags, status, marker in (
        ("publication", harness, [], 0, "** 0 of 8 failed"),
        ("publication-cover", harness, ["-DWITNESSES", "--cover", "cover"], 0, "** 8 of 8 covered (100.0%)"),
        ("publication-sync-negative", unsynced, [], 10, "no success after parent sync failure: FAILURE"),
        ("publication-negative", bad, [], 10, "no superseded publication: FAILURE")):
    cmd = [os.environ.get("CBMC", "cbmc"), str(path), "-I", str(out), "--function", "check_publication", *flags]
    result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=60)
    (out / (case + ".log")).write_text(result.stdout)
    if result.returncode != status or marker not in result.stdout:
        raise RuntimeError(result.stdout[-900:])
    print(marker)
inputs = [source, Path("scripts/delivery_state.py"), harness, Path(__file__), verify, out / "decision.h"]
record = dict(tool=json.loads((out / "report.json").read_bytes())["tool"], checks=8, reachable=8, ignored_sync="counterexample",
              generation_only="counterexample", sha256={p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs})
report.write_text(json.dumps(record, indent=2) + "\n")
