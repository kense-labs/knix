"""Bind local Linux proof inputs to a rebuild record and re-audit solver logs."""
import argparse
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from rebuild import checksum, digest, encode, snapshot


def match(observed, expected, label):
    if observed != expected:
        raise ValueError(f"proof input mismatch: {label}")


def debug_source(path, root, compiler=None):
    # Debug C embeds the absolute source tree only in line directives.
    data = path.read_bytes()
    if compiler is not None:
        # The same pinned stdlib can be inside the checkout but outside the
        # temporary replay tree. Treat only its exact line-directive prefix alike.
        library = re.escape(os.fsencode(compiler.resolve().parent / "stdlib") + b"/")
        data = re.sub(rb'^(#line [0-9]+ ")' + library, rb'\1@k-stdlib/', data, flags=re.M)
    prefix = re.escape(os.fsencode(root.resolve()) + b"/")
    return re.sub(rb'^(#line [0-9]+ ")' + prefix, rb'\1', data, flags=re.M)


def verify(record, target, compiler, *, workspace_logs=None):
    build = Path("build")
    formal = build / "formal"
    entry = build / "entry-proof"
    release = record["targets"][target]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        sources = snapshot(root)
        match(sources, record["sources"], "sources")
        match(digest(encode(sources)), release["source_sha256"], "source digest")
        match(checksum(compiler), release["tools"]["k"]["sha256"], "K compiler")
        for name in ("knix", "knix-bootstrap"):
            match(checksum(build / name), release["matches"][name], name)

        def extract(script, *args):
            return subprocess.check_output([sys.executable, "tests/" + script, *args])

        # Tests are not part of the distribution source inventory.
        contracts = Path("tests/contracts.k")
        (root / contracts).write_bytes(contracts.read_bytes())
        contract_hash = checksum(root / contracts)
        subprocess.run(["make", "build-inputs", f"K={compiler}"], cwd=root, check=True)
        models = {}
        for platform, main in (("check", "check.k"), ("linux", "knix_linux.k"),
                               ("windows", "windows_user_mode.k")):
            generated = root / (platform + ".c")
            flags = ["--debug"] if platform == "check" else []
            subprocess.run([compiler, "-o", generated, "--standalone", "--offline", "--locked", *flags, main],
                           cwd=root, check=True)
            models[platform] = checksum(generated)
            if platform == "check":
                normalized = debug_source(generated, root, compiler)
                match(normalized, debug_source(formal / "check.c", Path.cwd(), compiler), platform)
                models[platform] = digest(normalized)
                match(extract("formal/extract.py", formal / "check.c"), (formal / "generated.h").read_bytes(), "debug")
                continue
            if platform == "linux":
                match(models[platform], checksum(build / "knix.c"), "Linux build")
            header = extract("formal/extract.py", generated, "--controller")
            for directory in (formal / platform, entry / platform):
                match(models[platform], checksum(directory / "controller.c"), directory)
                match(header, (directory / "generated.h").read_bytes(), directory)
            decimal = extract("formal/decimal.py", generated)
            match(decimal, (formal / platform / "decimal.h").read_bytes(), "decimal")
            effective = b"".join(subprocess.check_output(["cc", "-E", "-P", "-x", "c", "-"], input=h)
                                 for h in (header, decimal))
            match(effective, (formal / platform / "effective.h").read_bytes(), "preprocessed model")
            match(extract("entry_proof/extract.py", generated, platform),
                  (entry / platform / "decision.h").read_bytes(), "entry")

        # Recreate reports without changing the archived solver output.
        reports = {}
        for suite in ("formal", "entry_proof"):
            name = suite.replace("_", "-")
            directory = build / name
            report = directory / "report.json"
            saved = report.read_bytes()
            (root / "tests" / suite).symlink_to(Path("tests", suite).resolve(), target_is_directory=True)
            for item in directory.rglob("*"):
                if item.is_file() and item.suffix in (".log", ".h"):
                    dest = root / item
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.symlink_to(item.resolve())
            subprocess.run([sys.executable, f"tests/{suite}/report.py"], cwd=root, check=True)
            match(saved, (root / report).read_bytes(), suite + " saved report")
            reports[name] = json.loads(saved)
        subprocess.run([sys.executable, Path("tests/workspace_proof/selection.py").resolve(),
                        (build / "knix.c").resolve()], cwd=root, check=True)
        if workspace_logs is not None:
            import shutil
            shutil.copytree(root / build / "workspace-proof", workspace_logs)
        reports["workspace-proof"] = json.loads((root / build / "workspace-proof/report.json").read_bytes())
        reports["selection"] = json.loads((root / build / "workspace-proof/selection.json").read_bytes())
        match(reports["selection"]["sha256"]["controller.c"], models["linux"], "mount selector")
    return dict(target=target, source_sha256=release["source_sha256"], controller=checksum(build / "knix"),
                contracts_sha256=contract_hash, generated=models, reports=reports)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rebuild", type=Path)
    parser.add_argument("--target", choices=("linux-x64", "linux-arm64"), required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    bundle = verify(json.loads(args.rebuild.read_bytes()), args.target, Path(os.environ["K"]).resolve(strict=True))
    args.report.write_bytes(encode(bundle))
