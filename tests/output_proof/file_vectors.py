"""Check generated Linux file-vector admission at an arbitrary reachable row."""
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from extract import one

HERE = Path(__file__).resolve().parent


def sha(data):
    return hashlib.sha256(data).hexdigest()


def project(source):
    helpers = [one(r"^static int64_t k_" + op + r"_i64\([^\n]+\) \{.*?^\}", source)
               for op in ("add", "mul")]
    helpers += [one(r"^static uint64_t k_" + op + r"_u64\([^\n]+", source)
                for op in ("shl", "add", "mul")]
    helpers.append(one(r"^static k_u64 knix_elf_le64_g8\([^\n]+\) \{.*?^\}", source))
    body = one(r"^static (?:K_NOINLINE )?k_i64 knix_io_snapshot_file_vectors_g7\([^\n]+\) \{(.*?)^\}", source)
    header = "    for (k_i64 i_g = 0; i_g < t12; i_g++) {"
    if body.count(header) != 1 or body.count("knix_elf_le64_g8(") != 1:
        raise ValueError("unexpected validation loop")
    # Earlier rows have passed. Each selected row must either reject the
    # table or permit the next iteration. The driver quantifies over i_g.
    body = body.replace(header, '    CHECK(i_g < t12, "selected row");\n    {')
    return "\n".join(helpers) + """
static k_i64 validate(k_u64 iov_addr_g, k_u64 iovcnt_raw_g, k_i64 i_g) {
    uint8_t *raw_g_data = raw.e;
    int64_t raw_g_len = 16384;
""" + body + "}\n"


def run(controller, out):
    source = controller.read_bytes()
    header = project(source.decode())
    prefix, _ = (HERE / "table.c").read_text().split('#include "meter.h"')
    harness = prefix + '#include "file.h"\n' + (HERE / "file_vectors.c").read_text()
    out.mkdir(parents=True, exist_ok=False)
    logs = {}
    report = dict(generated=sha(source), model=sha(header.encode()), harness=sha(harness.encode()),
                  files={n: sha((HERE / n).read_bytes()) for n in ("file_vectors.py", "file_vectors.c", "table.c", "extract.py")})
    for name, old, new, marker in (
            ("proof", "", "", "VERIFICATION SUCCESSFUL"),
            ("cover", "", "", "** 7 of 7 covered (100.0%)"),
            ("count", "(1024)", "(1023)", "file table admission: FAILURE"),
            ("length", "(9223372036854775807LL)", "(9223372036854775806LL)", "file table admission: FAILURE")):
        directory = out / name
        directory.mkdir()
        if old and header.count(old) != 1:
            raise ValueError("mutation site changed")
        (directory / "file.h").write_text(header.replace(old, new) if old else header)
        (directory / "check.c").write_text(harness)
        flags = (["-DWITNESSES", "--cover", "cover"] if name == "cover" else
                 ["--unwinding-assertions", "--signed-overflow-check", "--unsigned-overflow-check"])
        cmd = [os.environ.get("CBMC", "cbmc"), "--arch", "x86_64", "check.c", "--function", "meter",
               "--sat-solver", "cadical", *flags]
        result = subprocess.run(cmd, cwd=directory, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, timeout=120)
        logs[name] = result.stdout
        (directory / "solver.log").write_text(result.stdout)
        if result.returncode != (10 if old else 0) or marker not in result.stdout:
            raise RuntimeError((name, result.stdout[-1200:]))
        if name == "proof":
            report["properties"] = int(one(r"^\*\* 0 of ([1-9]\d*) failed ", result.stdout))
        print(name, marker, flush=True)
    report["logs"] = {n: sha(s.encode()) for n, s in logs.items()}
    (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    (out / "logs.json.gz").write_bytes(gzip.compress(json.dumps(logs, sort_keys=True).encode(), mtime=0))


if __name__ == "__main__":
    run(Path(sys.argv[1]), Path(sys.argv[2]))
