"""Induction step for the exact optimized parser, with the outer iteration cut at one byte."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from cli import LIMITS

HERE = Path(__file__).resolve().parent
EXTRACT = HERE.parent / "formal/decimal.py"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def once(text, old, new):
    if text.count(old) != 1:
        raise ValueError("unexpected transition site " + old)
    return text.replace(old, new)


def model(header):
    # Bind the reviewed loop shape, including all its exits and the absence of
    # other reads from the slice or uses of the index inside the transition.
    if sha(header) != "96dfa59b84553a7421da126c66d2d4cbe9ad3e2a6d2e7f8a89ef00b7ae2786d2":
        raise ValueError("review optimized parser before reapplying loop cut")
    text = header.decode()
    body = text[text.index("static k_u32 knix_limit_calls_parse_bounded_u32_"):]
    body = once(body, "knix_limit_calls_parse_bounded_u32_g16(", "transition(")
    body = once(body, "value_g = 0;", "value_g = seed;")
    body = once(body, "int64_t t2 = 0;", "int64_t t2 = index0;")
    body = once(body, "text_g.data[t2]", "text_g.data[0]")
    body = once(body, "t10 = value_g;", "continued = 1; t10 = value_g;")
    return text + body


def inputs(paths, baseline, arm):
    proof = json.loads(baseline.read_bytes())
    replay = json.loads(arm.read_bytes())
    if replay["baseline_sha256"] != sha(baseline.read_bytes()):
        raise ValueError("different proof baseline")
    expected = dict(proof["proof_bundle"]["generated"])
    expected["arm64"] = replay["controller_c"]
    headers = []
    for name, path in paths.items():
        data = path.read_bytes()
        if sha(data) != expected[name]:
            raise ValueError("different generated controller")
        calls = re.findall(rb" = knix_limit_calls_parse_bounded_u32_g\d+\([^\n]+?, (\d+), (\d+), &", data)
        # Windows emits two dispatchers. Check every call in both copies.
        copies = 2 if name == "windows" else 1
        if [(int(a), int(b)) for a, b in calls] != list(LIMITS.values()) * copies:
            raise ValueError("unexpected parser limits")
        header = subprocess.check_output([sys.executable, EXTRACT, path])
        if name == "windows":
            # The input byte and output flag are distinct in the harness.
            # Only the pointer qualifier and unreachable diagnostic ID differ.
            header = once(header, b"void *text_g_data", b"void *__restrict text_g_data")
            header = once(header, b"K_UNREACHABLE(k_file15, 38)", b"K_UNREACHABLE(k_file28, 38)")
        headers.append(header)
    if len(set(headers)) != 1:
        raise ValueError("different parser implementations")
    return model(headers[0])


def run(args):
    source = inputs(dict(linux=args.linux, windows=args.windows, arm64=args.arm64), args.baseline, args.arm)
    args.out.mkdir(parents=True, exist_ok=False)
    logs, results = {}, {}
    for arch in ("x86_64", "arm64"):
        for name, before, after in (("proof", "", ""), ("coverage", "", ""),
                                    ("upper", "> (k_u32)(high_g)", ">= (k_u32)(high_g)"),
                                    ("lower", ">= (k_u32)(low_g)", "> (k_u32)(low_g)"),
                                    ("digit", "k_sub_u8(byte_g, 48) > 9", "k_sub_u8(byte_g, 48) > 10")):
            changed = source
            if before:
                base, step = source.split("static k_u32 transition(")
                changed = base + "static k_u32 transition(" + once(step, before, after)
            (args.out / "transition.h").write_text(changed)
            flags = ["-DWITNESSES", "--cover", "cover"] if name == "coverage" else [
                "--unwinding-assertions", "--unsigned-overflow-check", "--signed-overflow-check"]
            proc = subprocess.run([os.environ.get("CBMC", "cbmc"), "--arch", arch, HERE / "step.c",
                                   "-I", args.out, "--function", "induction", "--unwind", "2",
                                   "--sat-solver", "cadical", *flags], stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, text=True, timeout=120)
            text = proc.stdout.replace(str(HERE), "tests/decimal_proof").replace(str(args.out.resolve()), "model")
            key = arch + "/" + name
            logs[key] = text
            if proc.returncode != (10 if before else 0) or f"Adding CPROVER library ({arch})" not in text:
                raise RuntimeError(text[-1500:])
            if before:
                prop = "exact final acceptance" if name == "lower" else "exact prefix continuation"
                if prop + ": FAILURE" not in text:
                    raise RuntimeError(text[-1500:])
                results[key] = "counterexample"
            elif name == "proof":
                count, = re.findall(r"^\*\* 0 of ([1-9]\d*) failed ", text, re.M)
                if not text.rstrip().endswith("VERIFICATION SUCCESSFUL"):
                    raise ValueError("proof incomplete")
                results[key] = int(count)
            else:
                if "** 6 of 6 covered (100.0%)" not in text:
                    raise ValueError("coverage incomplete")
                results[key] = 6
            print(key, results[key])
    (args.out / "transition.h").write_text(source)
    report = dict(schema=1, results=results, baseline_sha256=sha(args.baseline.read_bytes()),
                  arm_sha256=sha(args.arm.read_bytes()), model_sha256=sha(source.encode()),
                  files={p.name: sha(p.read_bytes()) for p in (HERE / "step.c", Path(__file__), EXTRACT, HERE / "cli.py")},
                  logs={k: sha(v.encode()) for k, v in logs.items()})
    (args.out / "logs.json.gz").write_bytes(gzip.compress(json.dumps(logs, sort_keys=True).encode(), mtime=0))
    (args.out / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("linux", "windows", "arm64", "baseline", "arm", "out"):
        parser.add_argument(name, type=Path)
    run(parser.parse_args())
