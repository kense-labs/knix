"""Exercise offline side-by-side deployment and restore a disposable workspace."""
import hashlib
import json
from time import monotonic_ns
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

# Embeddable Windows Python may put an older suite ahead of this directory.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from package_smoke import stage


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def package_id(directory, manifest, binary):
    archive, = directory.glob("*.zip")
    return dict(commit=manifest["commit"], zip_sha256=digest(archive), controller=digest(binary))


def interrupted_switch(root, after):
    # End a separate deployment process at one side of the atomic replacement.
    code = """
import os
from pathlib import Path
import sys
pending = Path("pending")
pending.write_text("new")
if sys.argv[1] == "before":
    os._exit(71)
pending.replace("active")
os._exit(72)
"""
    proc = subprocess.run([sys.executable, "-c", code, "after" if after else "before"],
                          cwd=root, timeout=15, capture_output=True)
    if proc.returncode != (72 if after else 71) or proc.stderr or proc.stdout:
        raise ValueError("unexpected switch result")
    pending = root / "pending"
    if pending.exists() == after or (not after and pending.read_text() != "new"):
        raise ValueError("inconsistent switch state")
    return proc.returncode


def exercise(root, previous, current):
    active = root / "active"
    pending = root / "pending"
    work = root / "data"
    work.mkdir()
    config = root / "config.json"
    config.write_bytes(b'{"input":"knix"}')
    (work / "persist").write_bytes(b"original")
    backup = root / "backup"
    shutil.copytree(work, backup)
    shutil.copyfile(config, root / "saved.json")
    old, first = stage(previous, root / "old")
    active.write_text("old")
    previous_id = package_id(previous, first, old)
    probes = []

    def probe(expected):
        directory = root / active.read_text()
        binary = directory / old.name
        if directory.name != expected or config.read_bytes() != (root / "saved.json").read_bytes():
            raise ValueError("wrong active directory or configuration")
        if (work / "persist").read_bytes() != b"original":
            raise ValueError("missing persistent state")
        sample = directory / "example.elf"
        subprocess.run([binary, "inspect", sample], cwd=directory, check=True, timeout=15, capture_output=True)
        if sys.platform != "darwin":
            source = root / "input"
            source.write_bytes(json.loads(config.read_bytes())["input"].encode())
            result = subprocess.run([binary, "run", "--ro", "/input", source, "--rw", work, "--", sample],
                                    cwd=directory, check=True, timeout=15, capture_output=True)
            output = work / "result"
            if result.stdout != b"hello from knix\n" or output.read_bytes() != b"knix":
                raise ValueError("writeback mismatch")
            output.unlink()
        probes.append(dict(active=expected, controller=digest(binary),
                           config=digest(config), persist=digest(work / "persist")))
        print("verified", expected)

    probe("old")
    broken = root / "truncated"
    broken.mkdir()
    archive, = current.glob("*.zip")
    (broken / archive.name).write_bytes(archive.read_bytes()[:512])
    shutil.copy(archive.with_suffix(".zip.sha256"), broken)
    try:
        stage(broken, root / "incomplete")
    except ValueError as exc:
        if "SHA-256 mismatch" not in str(exc):
            raise
    else:
        raise ValueError("accepted partial download")
    probe("old")
    new, second = stage(current, root / "new")
    if first["commit"] == second["commit"]:
        raise ValueError("expected two revisions")
    current_id = package_id(current, second, new)
    before = interrupted_switch(root, False)
    probe("old")
    after = interrupted_switch(root, True)
    probe("new")
    (work / "persist").write_bytes(b"changed")
    config.write_bytes(b"{}")
    start = monotonic_ns()
    work.rename(root / "quarantine")
    shutil.copytree(backup, work)
    shutil.copyfile(root / "saved.json", config)
    pending.write_text("old")
    pending.replace(active)
    probe("old")
    elapsed = monotonic_ns() - start
    if (root / "quarantine/persist").read_bytes() != b"changed":
        raise ValueError("lost replaced workspace")
    if package_id(previous, first, old) != previous_id or package_id(current, second, new) != current_id:
        raise ValueError("package changed")
    result = dict(schema=1, target=second["target"], previous=previous_id, current=current_id,
                  switch_exits=[before, after], probes=probes, rollback_ns=elapsed,
                  quarantined=digest(root / "quarantine/persist"))
    print("rollback evidence", json.dumps(result, sort_keys=True))
    print("rollback passed", first["version"], second["version"])


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="knix rollback ") as tmp:
        exercise(Path(tmp), Path(sys.argv[1]), Path(sys.argv[2]))
