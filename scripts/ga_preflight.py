"""Reconcile Linux x64 package and short-run evidence before the seven-day run."""
import argparse
from pathlib import Path

from ga_check import (TARGET, TRIALS, applications, check_rollback, encode, inspect_payload,
                      positive, recovery, require, runtime, sha, strict_json, vectors)
from ga_dependencies import REPORTS, validate_complete as dependencies
from ga_reproduce import validate as reproduction
from ga_source import ROOT, verify as source_identity
from stability import checkpoint, smoke_summary


def run_files(run):
    names = ("runtime", "git", "applications", "mounts", "exclusive", "sqlite-delete-exit",
             "sqlite-delete-timeout", "sqlite-wal-exit", "sqlite-wal-timeout")
    files = {name + ".json": run / "runtime" / (name + ".json") for name in names}
    for trials in TRIALS.values():
        for name, _, _ in trials:
            files[name + ".log"] = run / "runtime" / (name + ".log")
    files.update({name: run / "host" / name for name in REPORTS})
    files.update({"reproduction.json": run / "reproduction.json",
                  "package-vectors.json": run / "package-vectors.json",
                  "host-vectors.elf": run / "fixtures/host-vectors.elf"})
    return files


def replay(read, blob, binding, inventory, source):
    """Shared by the short-run check and collection of final evidence."""
    rebuild = read("rebuild.json")
    identity = source_identity(rebuild, source)
    require(encode(inventory) == blob("dependencies.json"), "wrong inventory")
    reproduction(read("reproduction.json"), binding, rebuild)
    host = dependencies(read, inventory)
    trial = read("runtime.json")
    # The release owner independently confirms this baseline at O39.
    rollback = check_rollback(blob("O39.log"), inventory, trial, trial)
    baseline = trial["previous_controller"]
    require(set(trial["logs"]) == {name for group in TRIALS.values() for name, _, _ in group},
            "unexpected runtime test set")
    results = {}
    for gate in TRIALS:
        results.update(runtime(gate, read, blob, binding, previous_controller=baseline))
    apps = applications(read("applications.json"))
    recovery(read, baseline, inventory["files"]["knix"]["sha256"])
    matrix = read("package-vectors.json")
    vectors(matrix, inventory, blob("host-vectors.elf"))
    return dict(source=identity, host=host, runtime_tests=len(trial["logs"]), operator=results,
                applications=apps, vectors=len(matrix["records"]), rollback_ns=rollback["rollback_ns"])


def preflight(run, package, commit, source=ROOT):
    files = run_files(run)
    archive, = package.glob("*.zip")
    files.update({"package.zip": archive, "rebuild.json": package / "rebuild.json",
                  "dependencies.json": package / "dependencies.json"})
    def blob(name):
        return files[name].read_bytes()

    def read(name):
        return strict_json(blob(name))

    binding, inventory = inspect_payload(blob("package.zip"), blob("rebuild.json"), TARGET, commit, False)
    results = replay(read, blob, binding, inventory, source)
    root = run / "smoke"
    for name, key in (("package.zip", "zip_sha256"), ("rebuild.json", "rebuild_sha256"),
                      ("dependencies.json", "dependencies_sha256")):
        require(sha((root / name).read_bytes()) == binding[key], "smoke package mismatch " + name)
    host = strict_json((root / "host.json").read_bytes())
    require(host["system"] == "Linux" and host["arch"] == "x86_64" and host["page_bytes"] == 4096
            and positive(host["uid"]) and host["dev"] is False and host["smoke"] is True,
            "unexpected smoke host or run type")
    inputs = {n: inventory["files"][n]["sha256"] for n in ("knix", "knix-bootstrap")}
    for n in ("concurrent.elf", "lifecycle.elf"):
        inputs[n] = sha((run / "fixtures" / n).read_bytes())
    modes = {}
    for mode in ("standard", "exclusive"):
        folder = root / mode
        data, record = checkpoint(folder / "evidence", folder / "build", False)
        require(record["inputs"] == inputs, "different smoke inputs " + mode)
        modes[mode] = smoke_summary(data, record, mode == "exclusive")
    expected = dict(status="SMOKE_ONLY", inputs=inputs, zip_sha256=binding["zip_sha256"], modes=modes)
    require(encode(expected) == encode(strict_json((root / "smoke.json").read_bytes())),
            "smoke summary mismatch")
    return dict(schema=1, status="SMOKE_ONLY", binding=binding, target=TARGET,
                smoke_sha256=sha(encode(expected)), **results)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    parser.add_argument("--package", type=Path, required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--source", type=Path, default=ROOT)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    result = preflight(args.run, args.package, args.commit, args.source)
    with args.out.open("xb") as stream:
        stream.write(encode(result))
    print(result["status"], result["binding"]["zip_sha256"])
