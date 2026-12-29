"""Run Linux diagnostics, policy, workspace, applications and recovery on a staged candidate."""
import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from delivery import encode, inspect_payload, sha
from package_smoke import stage
from qualification import applications, require
from rebuild import snapshot
from check_entry_matrix import check as check_entry


def run(args, tmp):
    require(platform.system() == "Linux" and os.getuid() != 0 and os.sysconf("SC_PAGE_SIZE") == 4096,
            "requires an unprivileged Linux host with 4 KiB pages")
    target = {"x86_64": "linux-x64", "aarch64": "linux-arm64"}[platform.machine()]
    archive, = args.package.glob("*.zip")
    rebuild = args.package / "rebuild.json"
    raw = rebuild.read_bytes()
    record = json.loads(raw)
    binding, inventory = inspect_payload(archive.read_bytes(), raw, target, args.commit, args.development)
    require(encode(inventory) == (args.package / "dependencies.json").read_bytes(), "wrong inventory")
    require(snapshot(tmp / "source") == record["sources"], "different source tree")
    previous_zip, = args.previous.glob("*.zip")
    previous_digest = sha(previous_zip.read_bytes())
    old, baseline = stage(args.previous, tmp / "old")
    binary, manifest = stage(args.package, tmp / "build")
    require(baseline["commit"] != manifest["commit"], "rollback needs a distinct revision")
    for name in ("knix", "knix-bootstrap", "knixctl.py", "example.elf"):
        require(sha(binary.with_name(name).read_bytes()) == inventory["files"][name]["sha256"],
                "wrong installed " + name)
    out = args.out
    out.mkdir(mode=0o700)
    logs = {}
    env = dict(os.environ, KNIX_STRICT_APPS="1", PYTHONDONTWRITEBYTECODE="1")
    env["K"] = subprocess.check_output(["sh", "scripts/toolchain.sh"], cwd=ROOT, text=True,
                                       env=dict(env, KNIX_USE_PINNED_TOOLCHAIN="1")).strip()
    require(sha(Path(env["K"]).read_bytes()) == record["tools"]["k"]["sha256"], "wrong compiler")

    def execute(label, script, *params, cwd=ROOT):
        log = out / (label + ".log")
        start = time.monotonic_ns()
        with log.open("xb") as stream:
            subprocess.run([sys.executable, "-u", "tests/" + script + ".py", *params],
                           cwd=cwd, env=env, check=True, timeout=1800, stdout=stream, stderr=subprocess.STDOUT)
        logs[label] = dict(test=script, elapsed_ns=time.monotonic_ns()-start, exit=0, sha256=sha(log.read_bytes()))
        print(label, script, "passed", flush=True)

    execute("O32", "diagnostics", binary, "--evidence")
    execute("O33", "operator_policy", args.package, "--evidence")
    execute("entry", "entry_matrix", binary)
    check_entry(json.loads((out / "entry.log").read_bytes()), record)
    execute("mounts", "workspace_mounts", binary, binary.with_name("example.elf"), out / "mounts.json")
    execute("O39", "rollback", args.previous, args.package)
    execute("delivery", "test_delivery", archive, rebuild, "--native")
    # Reuse integration.py's ordinary build layout without touching a developer build.
    for name in ("k.kcl", "k.lock"):
        shutil.copyfile(ROOT / name, tmp / name)
    for name in ("tests", "src", "scripts"):
        shutil.copytree(ROOT / name, tmp / name, ignore=shutil.ignore_patterns("__pycache__"))
    execute("integration", "integration", cwd=tmp)
    shutil.copyfile(tmp / "build/applications.json", out / "applications.json")
    applications(json.loads((out / "applications.json").read_bytes()))
    require("skipped" not in (out / "integration.log").read_text().lower(), "integration skipped a case")
    for label, script in (("git", "git_recovery"), ("exclusive", "workspace_recovery")):
        previous = ["--previous-package", args.previous] if label == "git" else []
        execute(label, script, "--knix", binary, *previous, "--report", out / (label + ".json"))
    for journal in ("delete", "wal"):
        for fault in ("exit", "timeout"):
            name = f"sqlite-{journal}-{fault}"
            execute(name, "sqlite_recovery", "--knix", binary, "--journal", journal, "--fault", fault,
                    "--previous-package", args.previous, "--report", out / (name + ".json"))
    require(sha(archive.read_bytes()) == binding["zip_sha256"] and rebuild.read_bytes() == raw,
            "candidate changed")
    for path, package in ((binary, manifest), (old, baseline)):
        for name in ("knix", "knix-bootstrap"):
            require(sha(path.with_name(name).read_bytes()) == package["files"][name], "runtime changed")
    require(sha(previous_zip.read_bytes()) == previous_digest, "previous package changed")
    data = dict(schema=1, binding=binding, previous_zip_sha256=previous_digest, previous_controller=baseline["files"]["knix"],
                previous_commit=baseline["commit"], logs=logs)
    (out / "runtime.json").write_bytes(encode(data))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("package", "previous", "out"):
        parser.add_argument(key, type=lambda s: Path(s).resolve())
    parser.add_argument("--commit", required=True)
    parser.add_argument("--development", action="store_true")
    opts = parser.parse_args()
    with tempfile.TemporaryDirectory() as working:
        run(opts, Path(working))
