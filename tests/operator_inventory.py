"""Inventory the modules remaining loaded by isolated knixctl commands in trusted packages."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from package_smoke import stage

# Keep the initial snapshot free of imports from the inventory writer.
WORKER = """
import sys
out = sys.argv.pop(1)
sys.argv.pop(0)
initial = set(sys.modules)
code = compile(open(sys.argv[0], "rb").read(), sys.argv[0], "exec")
try:
    exec(code, {"__name__": "__main__", "__file__": sys.argv[0], "__package__": None})
except SystemExit as exc:
    status = exc.code
else:
    raise RuntimeError("operator did not return an exit status")
snapshot = {n: (m.__spec__.origin, n in initial) for n,m in tuple(sys.modules.items())
            if n != "__main__" and isinstance(m, type(sys))}
import json
with open(out, "x", encoding="utf-8") as stream:
    json.dump(snapshot, stream)
sys.exit(status)
"""


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def describe(origin, prefixes):
    if origin in ("built-in", "frozen"):
        return dict(kind=origin)
    require(origin and Path(origin).is_absolute(), "missing module origin")
    path = Path(origin).resolve()
    require(any(base in path.parents for base in prefixes), "outside interpreter prefix")
    require(not {"site-packages", "dist-packages"}.intersection(p.lower() for p in path.parts),
            "third party package")
    if path.is_file():
        kind = {".py": "source", ".pyc": "bytecode", ".pyd": "extension", ".so": "extension"}
        require(path.suffix in kind, "unknown module type")
        return dict(kind=kind[path.suffix], sha256=sha(path.read_bytes()))
    archive, = [p for p in path.parents if p.suffix == ".zip" and p.is_file()]
    with zipfile.ZipFile(archive) as bundle:
        member = path.relative_to(archive).as_posix()
        require(bundle.namelist().count(member) == 1, "ambiguous zip module")
        return dict(kind="zip", sha256=sha(bundle.read(member)), archive_sha256=sha(archive.read_bytes()))


def collect(candidate, root):
    binary, manifest = stage(candidate, root)
    raw = (candidate / "dependencies.json").read_bytes()
    direct = json.loads(raw)
    archive, = candidate.glob("*.zip")
    require(direct["kind"] == "knix-direct-dependencies" and direct["schema"] == 1
            and direct["target"] == manifest["target"] and direct["commit"] == manifest["commit"]
            and direct["zip_sha256"] == sha(archive.read_bytes()), "wrong inventory")
    for name, item in direct["files"].items():
        require(item["sha256"] == manifest["files"][name], "different packaged file")
    tool = root / "knixctl.py"
    policy = root / "policy.json"
    sample = root / "example.elf"
    valid = dict(schema=1, image=str(sample))
    modules, cases = {}, {}
    initial = None
    prefixes = {Path(x).resolve() for x in (sys.base_prefix, sys.base_exec_prefix)}
    cache = root / "empty-cache"

    def observe(label, data, code, phase=None, extra=()):
        nonlocal initial
        policy.write_text(json.dumps(data))
        report, snapshot = root / label, root / (label + ".json")
        argv = ["run", policy, "--report", report] if phase else ["check", policy]
        child = subprocess.run([sys.executable, "-I", "-S", "-B", "-X", "pycache_prefix=" + str(cache),
                                "-c", WORKER, snapshot, tool, *argv, *extra], capture_output=True, timeout=90)
        require(child.returncode == code, f"{label}: expected {code}, got {child.returncode}")
        if phase:
            payload = (report / "report.json").read_bytes()
            with zipfile.ZipFile(report / "diagnostics.zip") as bundle:
                require(bundle.namelist() == ["report.json"] and bundle.read("report.json") == payload,
                        "invalid diagnostics")
            record = json.loads(payload)
            require(record["phase"] == phase and record["exit"] == code, "wrong phase")
            require(not child.stderr and child.stdout == (b"hello from knix\n" if code == 42 else b""),
                    "unexpected run output")
            if phase != "digest_mismatch":
                require(record["controller_sha256"] == manifest["files"][binary.name], "wrong controller")
        elif code:
            require(not child.stdout and json.loads(child.stderr)["error"] == "invalid_policy", "policy accepted")
        else:
            require(not child.stderr and json.loads(child.stdout)["policy_sha256"] == sha(
                json.dumps(data, sort_keys=True, separators=(",", ":")).encode()), "bad policy")
        entries = json.loads(snapshot.read_bytes())
        startup = sorted(name for name, (_, early) in entries.items() if early)
        if initial is None:
            initial = startup
        require(initial == startup, "startup changed")
        require(set(direct["files"]["knixctl.py"]["imports"]) <= entries.keys(), "missing direct import")
        for name, (origin, _) in entries.items():
            require(re.fullmatch(r"[\w.]+", name), "unexpected module name")
            row = describe(origin, prefixes)
            require(modules.setdefault(name, row) == row, "module changed")
        cases[label] = dict(exit=code, phase=phase, loaded=sorted(entries.keys()-set(initial)))

    observe("check", valid, 0)
    observe("reject", dict(valid, network=True), 2)
    observe("stale", valid, 2, "digest_mismatch", ("--expect", "0" * 64))
    observe("bad_image", dict(valid, image=str(tool)), 126, "image_rejected")
    if sys.platform == "darwin":
        observe("sample", valid, 125, "unavailable")
    else:
        observe("sample", valid, 42, "controller_exit")
    return dict(kind="knix-operator-runtime", schema=1, target=manifest["target"], direct_sha256=sha(raw),
                operator_sha256=manifest["files"][tool.name], python=sys.version.split()[0],
                executable_sha256=sha(Path(sys.executable).read_bytes()), startup=initial, modules=modules,
                cases=cases, collector_sha256=sha(Path(__file__).read_bytes().replace(b"\r\n", b"\n")))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        result = collect(args.candidate, Path(tmp))
    with args.report.open("xb") as stream:
        stream.write((json.dumps(result, sort_keys=True, indent=2) + "\n").encode())
    print(result["target"], len(result["modules"]), "observed modules")
