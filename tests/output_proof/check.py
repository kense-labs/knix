"""Check output quota transitions against verified release inputs with CBMC."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from extract import extract, vectors, table


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def check(target, source, directory, logs, model):
    windows = target == "windows-x64"
    arch = "arm64" if target == "linux-arm64" else "x86_64"
    directory.mkdir()
    header = {"vector": vectors, "meter": extract, "table": table}[model](source.decode(), windows)
    (directory / "meter.h").write_text(header)
    if windows:
        old, new = "size_g), 16));", "size_g), 15));"
        limit, replacement = "t0.e[0] = fd_g;", "t0.e[0] = 1;"
    else:
        old, new = "k_sub_u64((*output_left_g),", "k_sub_u64((*output_left_g), 0 *"
        limit, replacement = "count_g = b_g;", "count_g = a_g_2;"
    results = {}
    mutations = [
        ("debit", old, new, "exact debit: FAILURE"),
        ("record" if windows else "offer", limit, replacement,
         "record metadata: FAILURE" if windows else "exact relay extent: FAILURE")]
    if model == "vector":
        site = "goto L4;" if windows else "goto L25;"
        mutations = [
            ("sum", "total_g = k_add_i64(total_g,", "total_g = k_add_i64(0,", "partial total: FAILURE"),
            ("short", site, "(void)0;", "continue only on full span: FAILURE")]
    if model == "table":
        mutations = [
            ("count", "(1024)", "(1023)", "table admission: FAILURE"),
            ("endian", "k_mul_i64((k_i64)(i_g), 8,", "k_mul_i64((k_i64)(i_g), 7,",
             "little endian fields: FAILURE")]
    for name, before, after, marker in (
            ("proof", "", "", "VERIFICATION SUCCESSFUL"),
            ("cover", "", "", "** 7 of 7 covered (100.0%)"), *mutations):
        include = directory
        if before:
            if header.count(before) != 1:
                raise ValueError("mutation site changed")
            include = directory / name
            include.mkdir()
            (include / "meter.h").write_text(header.replace(before, after))
        flags = ["-DWIN_MODEL"] if windows else []
        flags += (["-DWITNESSES", "--cover", "cover"] if name == "cover" else
                  ["--unwinding-assertions", "--unsigned-overflow-check", "--signed-overflow-check"])
        command = [os.environ.get("CBMC", "cbmc"), "--arch", arch, HERE / (model + ".c"),
                   "-I", include.resolve(), "--function", "meter", "--sat-solver", "cadical", *flags]
        p = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=120)
        text = p.stdout.replace(str(HERE), "tests/output_proof").replace(str(directory.resolve()), "model")
        if (p.returncode != (10 if before else 0) or marker not in text
                or f"Adding CPROVER library ({arch})" not in text):
            raise RuntimeError((target, name, text[-1400:]))
        logs[target + "/" + name] = text
        if name == "proof":
            count, = re.findall(r"^\*\* 0 of ([1-9]\d*) failed ", text, re.M)
            results[name] = int(count)
        else:
            results[name] = "counterexample" if before else 7
        print(target, name, results[name], flush=True)
    return dict(arch=arch, generated=sha(source), model=sha(header.encode()), results=results)


def run(args):
    release, arm = (json.loads(path.read_bytes()) for path in (args.release, args.arm))
    if arm["baseline_sha256"] != sha(args.release.read_bytes()):
        raise ValueError("different release")
    args.out.mkdir(parents=True, exist_ok=False)
    targets, logs = {}, {}
    for name, path in (("linux-x64", args.linux), ("linux-arm64", args.arm64), ("windows-x64", args.windows)):
        source = path.read_bytes()
        expected = arm["controller_c"] if name == "linux-arm64" else release["packages"][name]["generated"]
        if sha(source) != expected:
            raise ValueError("different controller")
        targets[name] = check(name, source, args.out / name, logs, args.model)
    data = dict(schema=1, targets=targets, release_sha256=sha(args.release.read_bytes()),
                arm_sha256=sha(args.arm.read_bytes()), logs={k: sha(v.encode()) for k, v in logs.items()},
                files={name: sha((HERE / name).read_bytes()) for name in (args.model + ".c", "extract.py", "check.py")})
    (args.out / "logs.json.gz").write_bytes(gzip.compress(json.dumps(logs, sort_keys=True).encode(), mtime=0))
    (args.out / "report.json").write_text(json.dumps(data, sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("linux", "windows", "arm64", "release", "arm", "out"):
        parser.add_argument(name, type=Path)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--vector", dest="model", action="store_const", const="vector")
    modes.add_argument("--table", dest="model", action="store_const", const="table")
    parser.set_defaults(model="meter")
    run(parser.parse_args())
