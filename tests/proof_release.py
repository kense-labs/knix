"""Link proof inputs and logs to both x64 candidate ZIPs from a single checkout."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

from proof_bundle import checksum, digest, encode, match, verify
from delivery import inspect_payload

ROOT = Path(__file__).resolve().parents[1]
TARGETS = ("linux-x64", "windows-x64")


def package(directory, target, commit, development):
    archive, = directory.glob("*.zip")
    raw = (directory / "rebuild.json").read_bytes()
    binding, inventory = inspect_payload(archive.read_bytes(), raw, target, commit, development)
    match((directory / "dependencies.json").read_bytes(), encode(inventory), target + " dependencies")
    return json.loads(raw), binding


def link(records, inputs, bundle, windows_c, windows_exe):
    linux, windows = (records[t] for t in TARGETS)
    match(windows["sources"], linux["sources"], "Windows sources")
    match(windows["source_sha256"], linux["source_sha256"], "source identity")
    match(windows["dirty"], linux["dirty"], "development status")
    match(windows["commit"], linux["commit"], "commit")
    match(bundle["target"], "linux-x64", "proof target")
    match(bundle["source_sha256"], linux["source_sha256"], "proof sources")
    match(bundle["controller"], linux["matches"]["knix"], "Linux controller")
    match(windows_c, bundle["generated"]["windows"], "Windows generated controller")
    match(windows_exe, windows["matches"]["knix.exe"], "Windows executable")
    return {name: dict(binding=inputs[name], files=records[name]["matches"],
                       generated=bundle["generated"][name.split("-")[0]]) for name in TARGETS}


def collect(args):
    records, inputs = {}, {}
    for target in TARGETS:
        records[target], inputs[target] = package(args.candidates / target, target, args.commit,
                                                  args.allow_development)
    combined = dict(targets=records, sources=records["linux-x64"]["sources"])
    compiler = Path(os.environ["K"]).resolve(strict=True)
    workspace = args.report.parent / "workspace-proof"
    bundle = verify(combined, "linux-x64", compiler, workspace_logs=workspace)
    windows = args.windows_build
    packages = link(records, inputs, bundle, checksum(windows / "knix.c"), checksum(windows / "knix.exe"))
    subprocess.run([sys.executable, "tests/delivery_proof/publication.py"], cwd=ROOT, check=True)
    delivery = ROOT / "build/delivery-proof"
    logs = {}
    for directory in (Path("build/formal"), Path("build/entry-proof"), workspace, delivery):
        for path in directory.rglob("*.log"):
            logs[directory.name + "/" + path.relative_to(directory).as_posix()] = checksum(path)
    return dict(schema=1, kind="knix-release-proofs", commit=args.commit, dirty=records["linux-x64"]["dirty"],
                packages=packages, proof_bundle_sha256=digest(encode(bundle)), proof_bundle=bundle,
                delivery={name: json.loads((delivery / (name + ".json")).read_bytes())
                          for name in ("report", "publication")}, log_sha256=logs,
                auditor_sha256={name: checksum(ROOT / "tests" / name)
                                for name in ("proof_bundle.py", "proof_release.py")})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidates", type=Path)
    parser.add_argument("--windows-build", type=Path, default=Path("build/windows-user-mode"))
    parser.add_argument("--commit", required=True)
    parser.add_argument("--allow-development", action="store_true")
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    result = collect(args)
    with args.report.open("xb") as out:
        out.write(encode(result))
    print("verified proof bindings", args.commit, *TARGETS)
