"""Exercise release and withdrawal on a real ZIP with disposable Ed25519 keys."""
import errno
import stat
import hashlib
import json
import os
import sqlite3
import zipfile
from unittest.mock import patch
from pathlib import Path
import subprocess
import sys
import tempfile
import time

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/delivery.py"


CRASH = """
import os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import delivery
phase, target, commit = sys.argv[2:5]
catalog, trust, archive, report, state, directory = map(Path, sys.argv[5:])
read = Path.read_bytes
publish = delivery.publish_new

def stop_read(path):
    if phase == "partial" and path.parent.name == "payload" and path.parent.parent.name.startswith(".knix-"):
        os._exit(71)
    return read(path)

def stop_publish(source, dest):
    if phase == "before":
        os._exit(72)
    publish(source, dest)
    os._exit(73)

Path.read_bytes = stop_read
delivery.publish_new = stop_publish
delivery.verify(catalog, trust, 1, target, archive, report, commit, True, state=state, stage=directory)
"""


def crash_recovery(root, archive, report, target, commit, catalog, trust, withdrawn, check, run, args):
    for phase, exit_code in (("partial", 71), ("before", 72), ("after", 73)):
        folder = root / phase
        folder.mkdir()
        dest, state = folder / "version", folder / "state.db"
        run(None, "init-state", state, "--target", target, "--min-generation", "1")
        current = args + ["--state", state]
        inspect = current + ["--check-staged", dest]
        check("superseded staging approval", values=inspect)
        result = subprocess.run([sys.executable, "-c", CRASH, SCRIPT.parent, phase, target, commit,
                                 catalog, trust, archive, report, state, dest], timeout=60)
        if result.returncode != exit_code:
            raise RuntimeError((phase, result.returncode))
        with sqlite3.connect(state) as db:
            row = db.execute("SELECT generation,kind,digest FROM current_decision").fetchall()
            if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)] or row != [
                    (1, "approval", hashlib.sha256(catalog.read_bytes()).hexdigest())]:
                raise ValueError("lost committed approval")
        db.close()
        abandoned, = folder.glob(".knix-*")
        if phase != "after":
            if dest.exists():
                raise ValueError("partially published directory")
            count = len(list((abandoned / "payload").iterdir()))
            with zipfile.ZipFile(archive) as bundle:
                if count != (1 if phase == "partial" else len(bundle.namelist())):
                    raise ValueError("unexpected interrupted file set")
            check(None, values=current + ["--stage", dest])
        elif (abandoned / "payload").exists():
            raise ValueError("rename did not consume source")
        check(None, values=inspect)
        check("FileExistsError", values=current + ["--stage", dest])
        check("withdrawn", withdrawn, values=inspect)
        check("superseded staging approval", values=inspect)
        retry = folder / "retry"
        check("stale or conflicting decision", values=current + ["--stage", retry])
        if retry.exists() or not dest.is_dir():
            raise ValueError("unexpected change after withdrawal")
        print("crash recovery passed", target, phase, flush=True)


def check_sync_faults(root, args, state):
    import delivery
    sync = os.fsync
    with zipfile.ZipFile(args[4]) as bundle:
        files = len(bundle.namelist())
    sequence = ["file"] * files + ([] if os.name == "nt" else ["directory"] * 3)
    for failure in [0, files - 1, *range(files, len(sequence)), None]:
        seen = []
        destination = root / f"sync-{failure}"

        def fault(fd):
            seen.append("directory" if stat.S_ISDIR(os.fstat(fd).st_mode) else "file")
            if failure == len(seen) - 1:
                raise OSError(errno.EIO, "injected sync error")
            sync(fd)

        visible = failure is None or failure > files
        with patch.object(os, "fsync", fault):
            try:
                delivery.verify(*args, state=state, stage=destination)
            except OSError as exc:
                if failure is None or "injected sync error" not in str(exc.__cause__ or exc):
                    raise
                if visible and "--check-staged" not in str(exc):
                    raise ValueError("ambiguous sync failure")
            else:
                if failure is not None:
                    raise ValueError("ignored sync failure")
        if seen != sequence[:None if failure is None else failure + 1]:
            raise ValueError("incorrect sync order")
        if destination.exists() != visible or list(root.glob(".knix-*")):
            raise ValueError("unexpected publication after sync failure")
        if visible:
            delivery.verify(*args, state=state, existing=destination)
    print("sync ordering and failure handling passed", args[3], flush=True)


def check_staging(root, catalog, trust, archive, report, target, commit, state, withdrawn):
    sys.path.insert(0, str(SCRIPT.parent))
    import delivery
    import delivery_state
    mutable = root / "input.zip"
    mutable.write_bytes(archive.read_bytes())
    destination = root / "verified snapshot"
    args = (catalog, trust, 1, target, mutable, report, commit, True)
    original = delivery_state.advance

    def swap(*values):
        original(*values)
        mutable.write_bytes(b"replaced after validation")

    with patch.object(delivery_state, "advance", swap):
        delivery.verify(*args, state=state, stage=destination)
    with zipfile.ZipFile(archive) as bundle:
        if set(bundle.namelist()) != {p.name for p in destination.iterdir()}:
            raise ValueError("wrong staged file set")
        for name in bundle.namelist():
            if (destination / name).read_bytes() != bundle.read(name):
                raise ValueError("wrong staged content")

    mutable.write_bytes(archive.read_bytes())
    check_sync_faults(root, args, state)
    separate = root / "competing.db"
    delivery_state.initialize(separate, target, 1)

    def revoke(*values):
        original(*values)
        subprocess.run([sys.executable, SCRIPT, "apply-withdrawal", withdrawn, "--state", separate,
                        "--signers", trust, "--min-generation", "1", "--target", target],
                       check=True, timeout=45, stdout=subprocess.DEVNULL)

    def deny(reason, effect):
        blocked = root / "blocked"
        with patch.object(delivery_state, "advance", effect):
            try:
                delivery.verify(*args, state=separate, stage=blocked)
            except ValueError as exc:
                if reason not in str(exc):
                    raise
            else:
                raise ValueError("invalid publication")
        if blocked.exists() or list(root.glob(".knix-*")):
            raise ValueError("partial publication")

    def expire(path, entry, digest):
        original(path, entry, digest)
        entry["expires"] = 1

    deny("expired staging approval", expire)
    deny("superseded staging approval", revoke)


def smoke(root, target):
    binary = root / ("knix.exe" if target == "windows-x64" else "knix")
    sample = root / "example.elf"

    def invoke(status, *args):
        result = subprocess.run([binary, *args], cwd=root, timeout=30, capture_output=True)
        if result.returncode != status:
            raise RuntimeError(result)
        return result.stdout

    if not invoke(0, "inspect", sample):
        raise ValueError("empty inspection")
    if target == "macos-arm64":
        invoke(125, "run", "--", sample)
    else:
        if target == "windows-x64":
            invoke(0, "admit", sample)
        if invoke(42, "run", "--", sample) != b"hello from knix\n":
            raise ValueError("wrong sample output")
        work = root.parent / "scratch"
        work.mkdir()
        source = root.parent / "input"
        source.write_bytes(b"knix")
        invoke(0, "run", "--ro", "/input", source, "--rw", work, "--", sample)
        if source.read_bytes() != b"knix" or (work / "result").read_bytes() != b"knix":
            raise ValueError("invalid sample writeback")
    print("staged execution passed", target, flush=True)


def exercise(root, archive, report, native=False):
    record = json.loads(report.read_bytes())
    target, commit = record["target"], record["commit"]
    key = root / "key"
    trust = root / "allowed"
    for path in (key, root / "other"):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", path], check=True, timeout=30)
        path.with_suffix(".allowed").write_text("knix-release " + path.with_suffix(".pub").read_text())
    trust.write_bytes(key.with_suffix(".allowed").read_bytes())
    catalog = root / "approval"
    expiry = str(int(time.time()) + 3600)
    args = [archive, report, "--target", target, "--commit", commit, "--allow-development"]

    def run(reason, *options):
        result = subprocess.run([sys.executable, SCRIPT, *options], capture_output=True, text=True, timeout=60)
        if reason is None:
            if result.returncode:
                raise RuntimeError(result.stderr)
        elif not result.returncode or reason not in result.stderr:
            raise RuntimeError((reason, result.stderr))

    def sign(path):
        subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-n", "knix-delivery",
                        "-f", key, path], check=True, timeout=30)

    def check(reason, path=catalog, minimum=1, signers=trust, values=args):
        run(reason, "verify", path, *values, "--min-generation", str(minimum), "--signers", signers)

    dependencies = root / "dependencies.json"
    run(None, "inventory", dependencies, *args)
    payload = json.loads(dependencies.read_bytes())
    if payload["target"] != target or payload["zip_sha256"] != record["zip_sha256"]:
        raise ValueError("wrong dependency identity")
    if payload["files"]["example.elf"]["imports"] or payload["files"]["example.elf"]["loader"]:
        raise ValueError("expected a standalone sample")
    run(None, "prepare", catalog, *args, "--generation", "1", "--expires", expiry)
    sign(catalog)
    check(None)
    check(None, values=args + ["--inventory", dependencies])
    dependencies.write_bytes(dependencies.read_bytes() + b" ")
    check("mismatched dependency inventory", values=args + ["--inventory", dependencies])

    def signed_variant(name, schema, checksum):
        path = root / name
        entry = json.loads(catalog.read_bytes())
        entry["schema"] = schema
        if checksum is None:
            del entry["approved"]["dependencies_sha256"]
        else:
            entry["approved"]["dependencies_sha256"] = checksum
        path.write_bytes((json.dumps(entry, indent=2, sort_keys=True) + "\n").encode())
        sign(path)
        return path

    check("invalid binding", signed_variant("wrong-inventory", 2, "0"*64))
    check("invalid binding", signed_variant("missing-inventory", 2, None))
    legacy = signed_variant("legacy", 1, None)
    check(None, legacy)
    check("unsigned or mismatched", legacy, values=args + ["--inventory", dependencies])

    # Recompute the outer hashes, leaving only the internal SBOM incorrect.
    with zipfile.ZipFile(archive) as bundle:
        members = {name: bundle.read(name) for name in bundle.namelist()}
    sbom = json.loads(members["sbom.spdx.json"])
    sbom["files"][0]["checksums"][1]["checksumValue"] = "0"*64
    members["sbom.spdx.json"] = json.dumps(sbom).encode()
    updated = hashlib.sha256(members["sbom.spdx.json"]).hexdigest()
    manifest = json.loads(members["manifest.json"])
    manifest["files"]["sbom.spdx.json"] = updated
    members["manifest.json"] = json.dumps(manifest).encode()
    changed = root / "changed.zip"
    with zipfile.ZipFile(changed, "w") as bundle:
        for name, content in members.items():
            bundle.writestr(name, content)
    edited = root / "edited.json"
    edited.write_text(json.dumps(dict(record, sbom_sha256=updated,
                                      zip_sha256=hashlib.sha256(changed.read_bytes()).hexdigest())))
    run("SBOM file mismatch", "inventory", root / "bad", changed, edited, *args[2:])
    edited.write_text(json.dumps(dict(record, tools={})))
    run("incomplete build provenance", "inventory", root / "bad", archive, edited, *args[2:])
    wrong_tool = json.loads(report.read_bytes())
    wrong_tool["tools"]["k"]["sha256"] = "0"*64
    edited.write_text(json.dumps(wrong_tool))
    run("unrecognized K compiler", "inventory", root / "bad", archive, edited, *args[2:])
    check("signature verification failed", signers=root / "other.allowed")
    check("signed decision mismatch", values=args + ["--target", "linux-x64" if target != "linux-x64" else "linux-arm64"])
    check("rebuild identity mismatch", values=args + ["--commit", "0" * 40])
    if record["dirty"]:
        check("unapproved development build", values=args[:-1])
    for i in (0, 1):
        changed = args.copy()
        changed[i] = root / "corrupt"
        changed[i].write_bytes(args[i].read_bytes() + b" ")
        check("signed decision mismatch", values=changed)
    expired = root / "expired"
    expired.write_text(json.dumps(dict(json.loads(catalog.read_bytes()), expires=1)))
    sign(expired)
    check("expired decision", expired)
    withdrawn = root / "withdrawal"
    run(None, "withdraw", withdrawn, "--target", target, "--generation", "2", "--expires", expiry)
    sign(withdrawn)
    check("withdrawn", withdrawn, 2)
    check("stale decision", minimum=2)
    # Every CLI invocation is a new process. The supplied minimum deliberately
    # stays at one, so stale decisions can only be rejected by durable state.
    state = root / "state file #1.db"
    init = ["init-state", state, "--target", target, "--min-generation", "1"]
    run(None, *init)
    persistent = args + ["--state", state]
    check(None, values=persistent)
    staged = root / "version one"
    check("staging requires", values=args + ["--stage", staged])
    check("staging requires", legacy, values=persistent + ["--stage", staged])
    check(None, values=persistent + ["--stage", staged])
    check("FileExistsError", values=persistent + ["--stage", staged])
    empty = root / "existing"
    empty.mkdir()
    check("FileExistsError", values=persistent + ["--stage", empty])
    if list(empty.iterdir()) or list(root.glob(".knix-*")):
        raise ValueError("destination modified or staging residue")
    check_staging(root, catalog, trust, archive, report, target, commit, state, withdrawn)
    inspect = persistent + ["--check-staged", staged]
    check(None, values=inspect)
    extra = staged / "extra"
    extra.touch()
    check("unexpected staged file set", values=inspect)
    extra.unlink()
    readme = staged / "README.md"
    content = readme.read_bytes()
    readme.write_bytes(content + b"!")
    check("staged file mismatch", values=inspect)
    readme.write_bytes(content)
    if os.name != "nt":
        readme.chmod(0o700)
        check("unexpected staged permissions", values=inspect)
        readme.chmod(0o600)
        other = root / "linked"
        os.link(readme, other)
        check("unexpected staged file type", values=inspect)
        other.unlink()
        readme.rename(other)
        readme.symlink_to(other)
        check("unexpected staged file type", values=inspect)
        readme.unlink()
        other.rename(readme)
    check(None, values=inspect)
    crash_recovery(root, archive, report, target, commit, catalog, trust, withdrawn, check, run, args)
    if native:
        smoke(staged, target)
    check(None, values=persistent)
    check("conflicting decision", legacy, values=persistent)
    apply = ["--state", state, "--target", target, "--min-generation", "1", "--signers", trust]
    run("expected withdrawal", "apply-withdrawal", catalog, *apply)
    wrong = "linux-arm64" if target == "linux-x64" else "linux-x64"
    run("signed decision mismatch", "apply-withdrawal", withdrawn, *apply, "--target", wrong)
    run("signature verification failed", "apply-withdrawal", withdrawn, *apply, "--signers", root / "other.allowed")
    check(None, values=persistent)
    run(None, "apply-withdrawal", withdrawn, *apply)
    run(None, "apply-withdrawal", withdrawn, *apply)
    check("stale or conflicting decision", values=persistent)
    run("FileExistsError", *init)
    reinstated = root / "reinstated"
    run(None, "prepare", reinstated, *args, "--generation", "3", "--expires", expiry)
    sign(reinstated)
    check("mismatched dependency inventory", reinstated, values=persistent + ["--inventory", dependencies])
    run(None, "apply-withdrawal", withdrawn, *apply)
    check(None, reinstated, values=persistent)
    run("stale or conflicting decision", "apply-withdrawal", withdrawn, *apply)

    # Two clients race. A late approval may never undo the revocation.
    revoke = root / "revoke"
    run(None, "withdraw", revoke, "--target", target, "--generation", "4", "--expires", expiry)
    sign(revoke)
    with subprocess.Popen([sys.executable, SCRIPT, "verify", reinstated, *persistent,
                           "--min-generation", "1", "--signers", trust],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as client:
        run(None, "apply-withdrawal", revoke, *apply)
        _, errors = client.communicate(timeout=30)
        if client.returncode and b"stale or conflicting decision" not in errors:
            raise RuntimeError(errors)
    check("stale or conflicting decision", reinstated, values=persistent)
    with sqlite3.connect(state) as conn:
        if conn.execute("SELECT generation,kind FROM current_decision").fetchall() != [(4, "withdrawal")]:
            raise ValueError("lost withdrawal")
    conn.close()
    state.unlink()
    check("FileNotFoundError", reinstated, values=persistent)
    if state.exists():
        raise ValueError("implicitly reset missing state")
    catalog.write_bytes(catalog.read_bytes() + b" ")
    check("signature verification failed")
    print("signature, integrity, identity, expiry, withdrawal and replay passed", target)


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("report", type=Path)
    parser.add_argument("--native", action="store_true", help="execute trusted staged output on its target host")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        exercise(Path(tmp), args.archive, args.report, args.native)
