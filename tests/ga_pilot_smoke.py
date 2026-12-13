"""Exercise the packaged Linux pilot CLI and its rejection paths with project-owned data."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from ga_pilot import contents, execute, validate_release
from package_smoke import stage
from qualification import require

HERE = Path(__file__).resolve().parent


def run(package, root, *, no_site=False):
    sample = root / "sample"
    sample.mkdir()
    shutil.copyfile(HERE / "pilot_ledger.py", sample / "pilot_ledger.py")
    (sample / "data").write_text("".join(f"{n}\n" for n in range(1, 129)))
    job = dict(pilot_id="engineering-sqlite-demo", data=str(sample), image="/usr/bin/python3",
               libraries=[p for p in ("/usr", "/lib", "/lib64") if Path(p).is_dir()],
               cancel_ms=3000, timeout_ms=30000)
    flags = ["-I", "-B"] + (["-S"] if no_site else [])
    for phase in ("run", "interrupt", "recover"):
        job[phase] = [*flags, "pilot_ledger.py", phase]
    # A trusted job may finish with a reserved exit code even after writing its marker.
    binary, _ = stage(package, root / "install")
    for mode in ("native", "standard", "exclusive"):
        work = root / f"{mode}-stderr"
        work.mkdir()
        program = "import sys; sys.stderr.buffer.write(bytes(65537))"
        control = dict(job, run=[*flags, "-c", program])
        try:
            execute(control, binary, mode, work, "run", contents(work))
        except ValueError as exc:
            require(str(exc) == "pilot job failed", "unexpected diagnostic control result " + str(exc))
        else:
            raise ValueError("successful exit with diagnostic output accepted")
        print(mode, "nonempty stderr rejected", flush=True)
    for mode in ("standard", "exclusive"):
        for code in (124, 125):
            work = root / f"{mode}-{code}"
            work.mkdir()
            program = f"open('dirty.ready', 'wb').close(); raise SystemExit({code})"
            control = dict(job, interrupt=[*flags, "-c", program])
            try:
                execute(control, binary, mode, work, "interrupt", contents(work))
            except ValueError as exc:
                require(str(exc) == f"guest cancellation not confirmed (exit {code})",
                        "unexpected control result " + str(exc))
            else:
                raise ValueError("normal guest exit reported as cancellation")
            print(mode, "guest exit", code, "rejected", flush=True)
    spec = root / "spec.json"
    spec.write_text(json.dumps(job))
    oracle = root / "oracle.json"
    subprocess.run([job["image"], HERE / "pilot_ledger_reference.py", spec, oracle], check=True, timeout=30)
    expected = json.loads(oracle.read_bytes())
    for phase in ("run", "recover", "valid"):
        output = root / phase
        reference = json.loads(oracle.read_bytes())
        if phase != "valid":
            reference[phase]["stdout"] = "0" * 64
        approved = root / (phase + ".json")
        approved.write_text(json.dumps(reference))
        process = subprocess.run([sys.executable, HERE / "ga_pilot.py", spec, package, output,
                                  "--expectations", approved, "--samples", "3"],
                                 text=True, capture_output=True, timeout=180)
        if phase != "valid":
            require(process.returncode != 0 and "unexpected business result during " + phase in process.stderr
                    and not list(output.iterdir()), "missing rejection " + phase)
        else:
            require(process.returncode == 0, process.stderr)
            inventory = json.loads((package / "dependencies.json").read_bytes())
            report = json.loads((output / "pilot.json").read_bytes())
            observed = validate_release(report, inventory, job["pilot_id"], expected)
            require(observed == json.loads((output / "measurements.json").read_bytes())
                    and expected == json.loads((output / "expectations.json").read_bytes())
                    and all(item["jobs"] == 3 for item in observed.values()), "pilot replay")
        print(phase, "passed", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path)
    parser.add_argument("--no-site", action="store_true", help="run the standard-library demo with Python -S")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        run(args.package.resolve(), Path(directory), no_site=args.no_site)
