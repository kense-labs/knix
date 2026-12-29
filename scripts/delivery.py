"""Prepare or verify an offline, per-target release decision. Signing is external."""
import argparse
import hashlib
import io
import json
import os
import sys
import stat
from pathlib import Path
import re
import subprocess
import time
import tempfile
import zipfile

from runtime_inventory import inventory
from compiler_inventory import pins

TARGETS = ("linux-x64", "linux-arm64", "windows-x64", "macos-arm64")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()


def inspect_payload(data, raw, target, commit, development):
    if not re.fullmatch("[0-9a-f]{40}", commit) or target not in TARGETS:
        raise ValueError("invalid release identity")
    record = json.loads(raw)
    if (record["kind"] != "knix-rebuild" or record["schema"] != 1
            or record["target"] != target or record["commit"] != commit
            or record["zip_sha256"] != sha(data) or not record["sources"]
            or record["source_sha256"] != sha(encode(record["sources"]))):
        raise ValueError("rebuild identity mismatch")
    sources = record["sources"]
    required = {"Makefile", "scripts/rebuild.py", "scripts/toolchain.sh", "scripts/package.py",
                "scripts/knixctl.py", "scripts/compiler_inventory.py", "docs/candidate.md",
                "k.kcl", "k.lock", "src/k.kcl", "src/k.lock", "tests/fixtures/k.kcl",
                "tests/fixtures/k.lock", "tests/fixtures/rc_sample.k"}
    native = {"linux-x64": ["Linux", "x86_64"], "linux-arm64": ["Linux", "aarch64"],
              "macos-arm64": ["Darwin", "arm64"]}
    tools = {"make", "python", "k", "zig" if target == "windows-x64" else "cc"}
    modes = {"windows-x64": {"zig", "external"}, "macos-arm64": {"packager-generated"}}
    if target.startswith("linux-"):
        tools.add("musl-gcc")
        required.update(("knix_linux.k", "knix_bootstrap.k"))
        if target == "linux-x64":
            required.update(("scripts/linux_clock.S", "scripts/linux_clock.ld"))
    else:
        required.add("windows_user_mode.k" if target == "windows-x64" else "knix_darwin.k")
    compiler = pins().get("/".join(record["host"]))
    k_ver = compiler["name"].split("-")[1] if compiler else ""
    if (not required.issubset(sources) or not any(k.startswith("src/") for k in sources)
            or not all(re.fullmatch("[0-9a-f]{64}", v) for v in sources.values())
            or record["sample"] not in modes.get(target, {"musl-gcc"})
            or (target in native and record["host"] != native[target])
            or not tools.issubset(record["tools"])
            or any(not t["version"] or not re.fullmatch("[0-9a-f]{64}", t["sha256"])
                   for t in record["tools"].values())
            or not compiler
            or not record["tools"]["k"]["version"].startswith(f"k {k_ver} ")
            or (target == "windows-x64" and record["tools"]["zig"]["version"] != "0.16.0")):
        raise ValueError("incomplete build provenance")
    if compiler["compiler_sha256"] != record["tools"]["k"]["sha256"]:
        raise ValueError("unrecognized K compiler")
    with zipfile.ZipFile(io.BytesIO(data)) as bundle:
        manifest = json.loads(bundle.read("manifest.json"))
        dirty = manifest["dirty"]
        if type(dirty) is not bool or dirty is not record["dirty"] or (dirty and not development):
            raise ValueError("unapproved development build")
        version = ("dev-" if dirty else "rc-") + commit[:12]
        if (manifest["commit"], manifest["target"], manifest["version"]) != (commit, target, version):
            raise ValueError("manifest identity mismatch")
        files = {"README.md", "knixctl.py", "knix.exe" if target == "windows-x64" else "knix"}
        if target.startswith("linux-"):
            files.add("knix-bootstrap")
        if target != "macos-arm64":
            files.add("example.elf")
        expected = files | {"example.elf", "sbom.spdx.json"}
        if sorted(bundle.namelist()) != sorted(expected | {"manifest.json"}):
            raise ValueError("unexpected payload")
        actual = {key: sha(bundle.read(key)) for key in expected}
        if (manifest["files"] != actual or actual["sbom.spdx.json"] != record["sbom_sha256"]
                or record["matches"] != {key: actual[key] for key in files}):
            raise ValueError("payload mismatch")
        if (sources["scripts/knixctl.py"] != actual["knixctl.py"]
                or sources["docs/candidate.md"] != actual["README.md"]):
            raise ValueError("packaged source mismatch")
        inputs = inventory(bundle, manifest)
    inputs.update(compiler=compiler, zip_sha256=sha(data), source_sha256=record["source_sha256"], rebuild_sha256=sha(raw))
    return dict(commit=commit, zip_sha256=sha(data), rebuild_sha256=sha(raw),
                dependencies_sha256=sha(encode(inputs))), inputs


def binding(data, raw, target, commit, development):
    return inspect_payload(data, raw, target, commit, development)[0]


def decision(target, generation, expires, approved, schema=2):
    if type(schema) is not int or schema not in (1, 2):
        raise ValueError("unsupported decision")
    if type(generation) is not int or generation < 1 or type(expires) is not int or expires <= time.time():
        raise ValueError("invalid generation or expired decision")
    return encode(dict(schema=schema, kind="knix-delivery", target=target, generation=generation,
                       expires=expires, approved=approved))


def authenticate(catalog, signers, minimum, target):
    raw = catalog.read_bytes()
    # Windows OpenSSH 9.5p1 stalled with pipes and read/write handles in
    # integration tests. Use a read-only snapshot. A failed verification
    # must also be able to exit when the caller captures stderr.
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "decision"
        path.write_bytes(raw)
        with path.open("rb") as snapshot, (path.parent / "errors").open("wb") as errors:
            status = subprocess.run(["ssh-keygen", "-Y", "verify", "-n", "knix-delivery", "-I", "knix-release",
                                     "-f", str(signers), "-s", str(catalog) + ".sig"], stdin=snapshot,
                                    timeout=30, stdout=subprocess.DEVNULL, stderr=errors)
            if status.returncode:
                raise ValueError("signature verification failed")
    entry = json.loads(raw)
    if raw != decision(target, entry["generation"], entry["expires"], entry["approved"], entry["schema"]):
        raise ValueError("signed decision mismatch")
    if minimum < 1 or entry["generation"] < minimum:
        raise ValueError("stale decision")
    return entry, sha(raw)


def apply_withdrawal(catalog, signers, minimum, target, state):
    from delivery_state import advance
    entry, digest = authenticate(catalog, signers, minimum, target)
    if entry["approved"] is not None:
        raise ValueError("expected withdrawal")
    advance(state, entry, digest)
    return dict(target=target, withdrawn=True, generation=entry["generation"])


def sync_directory(path):
    if os.name == "nt":
        # Windows requests write-through on the move itself.
        return
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def publish_new(source, destination):
    # A check followed by POSIX rename could replace a concurrent empty directory.
    import ctypes as c
    if os.name == "nt":
        move = c.WinDLL("kernel32", use_last_error=True).MoveFileExW
        move.argtypes = [c.c_wchar_p, c.c_wchar_p, c.c_uint]
        move.restype = c.c_int
        if not move(str(source), str(destination), 8):  # MOVEFILE_WRITE_THROUGH, no replacement
            raise c.WinError(c.get_last_error())
        return
    libc = c.CDLL(None, use_errno=True)
    paths = os.fsencode(source), os.fsencode(destination)
    if sys.platform == "darwin":
        rename = libc.renamex_np
        rename.argtypes = [c.c_char_p, c.c_char_p, c.c_uint]
        status = rename(*paths, 4)  # RENAME_EXCL
    elif sys.platform == "linux":
        rename = libc.renameat2
        rename.argtypes = [c.c_int, c.c_char_p, c.c_int, c.c_char_p, c.c_uint]
        status = rename(-100, paths[0], -100, paths[1], 1)  # AT_FDCWD, RENAME_NOREPLACE
    else:
        raise ValueError("unsupported staging host")
    if status:
        code = c.get_errno()
        raise OSError(code, os.strerror(code), destination)


def require_current(db, entry, digest):
    if db.execute("PRAGMA user_version").fetchone() != (1,):
        raise ValueError("unsupported delivery state")
    rows = db.execute("SELECT target, generation, kind, digest FROM current_decision WHERE id=1").fetchall()
    if rows != [(entry["target"], entry["generation"], "approval", digest)]:
        raise ValueError("superseded staging approval")
    if time.time() >= entry["expires"]:
        raise ValueError("expired staging approval")


def staged_mode(name):
    return 0o700 if name in ("knix", "knix-bootstrap", "knix.exe") else 0o600


def check_staged(data, directory, state, entry, digest):
    from delivery_state import transaction

    def metadata(path, directory=False):
        info = path.lstat()
        kind = stat.S_ISDIR if directory else stat.S_ISREG
        if (not kind(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
                or (not directory and info.st_nlink != 1)):
            raise ValueError("unexpected staged file type or link")
        mode = 0o700 if directory else staged_mode(path.name)
        if os.name != "nt" and stat.S_IMODE(info.st_mode) != mode:
            raise ValueError("unexpected staged permissions")

    # Check a previously published directory without granting a new approval.
    # The deployment owner must prevent concurrent changes to this tree.
    with transaction(state) as db, zipfile.ZipFile(io.BytesIO(data)) as bundle:
        require_current(db, entry, digest)
        metadata(directory, directory=True)
        if sorted(p.name for p in directory.iterdir()) != sorted(bundle.namelist()):
            raise ValueError("unexpected staged file set")
        for name in bundle.namelist():
            path = directory / name
            metadata(path)
            if path.read_bytes() != bundle.read(name):
                raise ValueError("staged file mismatch")
        require_current(db, entry, digest)


def stage_verified(data, destination, state, entry, digest):
    from delivery_state import transaction
    # The caller has matched the exact in-memory ZIP to the signed decision
    # and checked the flat allowlist. Never reopen the archive by name.
    with tempfile.TemporaryDirectory(dir=destination.parent, prefix=".knix-") as tmp:
        staged = Path(tmp) / "payload"
        staged.mkdir(mode=0o700)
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
        # advance() has already committed. Serialize publication with any
        # competing withdrawals and reject an obsolete or expired approval.
        with transaction(state) as db:
            require_current(db, entry, digest)
            publish_new(staged, destination)
            try:
                sync_directory(destination.parent)
                sync_directory(staged.parent)
            except OSError as error:
                raise OSError("published directory visible but sync failed, use --check-staged") from error


def verify(catalog, signers, minimum, target, archive, report, commit, development=False,
           *, inventory_file=None, state=None, stage=None, existing=None):
    entry, digest = authenticate(catalog, signers, minimum, target)
    approved = entry["approved"]
    if approved is None:
        if state is not None:
            from delivery_state import advance
            advance(state, entry, digest)
        raise ValueError("withdrawn")
    if stage is not None and existing is not None:
        raise ValueError("ambiguous staging action")
    if (stage is not None or existing is not None) and (state is None or entry["schema"] != 2):
        raise ValueError("staging requires persistent state and a v2 approval")
    data, evidence = archive.read_bytes(), report.read_bytes()
    if approved["zip_sha256"] != sha(data) or approved["rebuild_sha256"] != sha(evidence):
        raise ValueError("signed decision mismatch")
    expected = binding(data, evidence, target, commit, development)
    if entry["schema"] == 1:
        # Legacy signatures authenticate the ZIP and rebuild record only.
        del expected["dependencies_sha256"]
    if approved != expected:
        raise ValueError("invalid binding")
    if inventory_file is not None and sha(inventory_file.read_bytes()) != approved.get("dependencies_sha256"):
        raise ValueError("unsigned or mismatched dependency inventory")
    if existing is not None:
        check_staged(data, existing, state, entry, digest)
        return approved
    if state is not None:
        from delivery_state import advance
        advance(state, entry, digest)
    if stage is not None:
        stage_verified(data, stage, state, entry, digest)
    return approved


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    init = commands.add_parser("init-state")
    init.add_argument("state", type=Path)
    init.add_argument("--target", choices=TARGETS, required=True)
    init.add_argument("--min-generation", type=int, required=True)
    for action in ("apply-withdrawal", "prepare", "withdraw", "verify", "inventory"):
        sub = commands.add_parser(action)
        sub.add_argument("catalog", type=Path)
        sub.add_argument("--target", choices=TARGETS, required=True)
        if action not in ("withdraw", "apply-withdrawal"):
            sub.add_argument("archive", type=Path)
            sub.add_argument("report", type=Path)
            sub.add_argument("--commit", required=True)
            sub.add_argument("--allow-development", action="store_true")
        if action in ("verify", "apply-withdrawal"):
            sub.add_argument("--state", type=Path, required=action == "apply-withdrawal")
            if action == "verify":
                staging = sub.add_mutually_exclusive_group()
                staging.add_argument("--check-staged", type=Path, help="check an existing directory against the current approval")
                staging.add_argument("--stage", type=Path, help="publish verified bytes to a new directory")
                sub.add_argument("--inventory", type=Path, help="require an exact match to a v2 signed inventory")
            sub.add_argument("--signers", type=Path, required=True)
            sub.add_argument("--min-generation", type=int, required=True)
        elif action != "inventory":
            sub.add_argument("--generation", type=int, required=True)
            sub.add_argument("--expires", type=int, required=True, help="Unix timestamp in seconds")
    a = parser.parse_args()
    if a.command == "init-state":
        from delivery_state import initialize
        initialize(a.state, a.target, a.min_generation)
    elif a.command == "apply-withdrawal":
        print(json.dumps(apply_withdrawal(a.catalog, a.signers, a.min_generation, a.target, a.state)))
    elif a.command == "inventory":
        _, inputs = inspect_payload(a.archive.read_bytes(), a.report.read_bytes(),
                                    a.target, a.commit, a.allow_development)
        with a.catalog.open("xb") as output:
            output.write(encode(inputs))
    elif a.command == "verify":
        approved = verify(a.catalog, a.signers, a.min_generation, a.target,
                          a.archive, a.report, a.commit, a.allow_development,
                          inventory_file=a.inventory, state=a.state, stage=a.stage, existing=a.check_staged)
        print(json.dumps(approved))
    else:
        allowed = None if a.command == "withdraw" else binding(
            a.archive.read_bytes(), a.report.read_bytes(), a.target, a.commit, a.allow_development)
        content = decision(a.target, a.generation, a.expires, allowed)
        with a.catalog.open("xb") as output:
            output.write(content)
