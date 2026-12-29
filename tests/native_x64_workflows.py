"""Exercise 45 file, process, compiler and database operations on a Debian rootfs.

Generate a trusted input archive on x86-64 Linux with --native --prepare.
Pass that same archive to each run. All writes go to temporary directories.
"""
import argparse
import concurrent.futures
import hashlib
import json
import platform
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
from pathlib import Path

from native_x64_host import identify

from native_x64_services import command

INPUTS = {
    "git": ["repo", "sink"],
    "sqlite": ["sample.db"],
    "pg": ["pg"],
    "compiler": ["main.c", "add.c", "exit.S", "exit.o", "add.o", "main.o", "native-result"],
    "python": [],
    "shell": [],
}
ENV = ["PYTHONHOME=/usr", "GIT_CONFIG_NOSYSTEM=1", "GIT_TEMPLATE_DIR=/usr/share/git-core/templates",
       "GIT_EXEC_PATH=/usr/lib/git-core", "GIT_TERMINAL_PROMPT=0"]


def prepare(args):
    script = Path(__file__).parent / "fixtures/prepare_x86_64.sh"
    with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as shared:
        cmd = command(args, Path(td), Path(shared), "usr/bin/bash", ["-se"], 120, network=False)
        proc = subprocess.run(cmd, input=script.read_bytes(), stdout=subprocess.PIPE, timeout=150, check=True)
        with args.inputs.open("xb") as out:
            out.write(proc.stdout)


def unpack(archive, group, work, native):
    with zipfile.ZipFile(archive) as source:
        for entry in source.infolist():
            if entry.filename.split("/")[0] not in INPUTS[group]:
                continue
            dest = Path(source.extract(entry, work))
            if native:
                dest.chmod((entry.external_attr >> 16) & 0o777)


def run_group(args, group):
    results = []
    with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as shared:
        w, shm = Path(td), Path(shared)
        unpack(args.inputs, group, w, args.native)

        def record(case, **data):
            results.append(dict(group=group, case=case, **data))

        def run(case, program, params, expect=b"", rc=0, write=None, stdin=b"", contains=False):
            start = time.monotonic()
            binary = "usr/bin/" + program if isinstance(program, str) and "/" not in program else program
            cmd = command(args, w, shm, binary, params, 45, network=False, extra_env=ENV)
            if stdin and not args.native:
                feed = w / "stdin.fixture"
                feed.write_bytes(stdin)
                cmd[2:2] = ["--stdin", feed]
                stdin = b""
            try:
                p = subprocess.run(cmd, input=stdin, capture_output=True, cwd=w, timeout=65)
                files = {f: (w / f).is_file() and (w / f).read_bytes().startswith(prefix)
                         for f, prefix in (write or {}).items()}
                if case == "archive" and files.get("repo.tar"):
                    with tarfile.open(w / "repo.tar") as archive:
                        files["member"] = archive.extractfile("a").read() == b"knix-committed\n"
                if case == "clone-local" and files.get("local/a"):
                    head = ".git/refs/heads/main"
                    files["commit"] = (w / "local" / head).read_bytes() == (w / "repo" / head).read_bytes()
                output = expect in p.stdout if contains else expect == p.stdout
                ok = p.returncode == rc and output and all(files.values())
                record(case, passed=ok, rc=p.returncode, stdout=p.stdout[:450].decode(errors="replace"),
                       stderr=p.stderr[:450].decode(errors="replace"), files=files,
                       seconds=round(time.monotonic() - start, 3))
                return ok
            except (OSError, KeyError, tarfile.TarError, subprocess.TimeoutExpired) as exc:
                record(case, passed=False, error=str(exc)[:300])
                return False

        if group == "git":
            def git(case, params, *positional, **options):
                return run(case, "git", ["-C", "repo"] + params, *positional, **options)

            contents = b"knix-committed\n"
            git("show", ["show", "HEAD:a"], contents)
            git("show-disambiguated", ["show", "HEAD:a", "--"], contents)
            git("walk", ["log", "-1", "--format=%s"], b"first test\n")
            git("fsck", ["fsck", "--full", "--strict"])
            git("archive", ["archive", "--format=tar", "--output=../repo.tar", "HEAD"],
                write={"repo.tar": b"pax_global_header"})
            run("clone-local", "git", ["clone", "-q", "repo", "local"], write={"local/a": contents})
            run("clone", "git", ["clone", "-q", "--no-local", "repo", "copy"], write={"copy/a": contents})
            git("push", ["push", "-q", "../sink", "main"], write={"sink/refs/heads/main": b""})
            (w / "repo/a").write_bytes(b"changed\n")
            git("restore", ["restore", "--", "a"], write={"repo/a": contents})
        elif group == "sqlite":
            read = ["-readonly", "sample.db"]
            total = "SELECT SUM(v) FROM counts;"
            run("expression", "sqlite3", [":memory:", "SELECT 17+25;"], b"42\n")
            run("reopen", "sqlite3", read + [total], b"42\n")
            run("integrity", "sqlite3", read + ["PRAGMA integrity_check;"], b"ok\n")
            insert = "BEGIN; INSERT INTO counts VALUES(3); "
            run("rollback", "sqlite3", ["sample.db", insert + "ROLLBACK; " + total], b"42\n")
            run("commit", "sqlite3", ["sample.db", insert + "COMMIT; " + total], b"45\n")
            run("verify-commit", "sqlite3", read + [total], b"45\n")
        elif group == "pg":
            d = "usr/lib/postgresql/15/bin/"
            if not args.native:
                cmd = command(args, w, shm, "usr/bin/chmod", ["700", "pg"], 30, network=False)
                setup = subprocess.run(cmd, capture_output=True, timeout=50)
                if setup.returncode:
                    for case in ("psql-version", "control", "single-sql"):
                        record(case, passed=False, blocked="guest chmod failed", rc=setup.returncode)
                    return results
            run("psql-version", d + "psql", ["--version"], b"psql (PostgreSQL) 15.", contains=True)
            run("control", d + "pg_controldata", ["pg"], b"Database cluster state:", contains=True)
            run("single-sql", d + "postgres", ["--single", "-D", "pg", "postgres"], b'answer = "42"',
                stdin=b"SELECT 17+25 AS answer;\n", contains=True)
        elif group == "compiler":
            prefix = ["-B/usr/lib/gcc/x86_64-linux-gnu/12/"]
            elf = b"\x7fELF"
            run("preprocess", "gcc", prefix + ["-E", "main.c"], b"int main(void)", contains=True)
            run("compile", "gcc", prefix + ["-O2", "-c", "main.c", "-o", "main2.o"], write={"main2.o": elf})
            run("assemble", "as", ["exit.S", "-o", "out.o"], write={"out.o": elf})
            run("link-from-assembled", "ld", ["out.o", "-o", "from-as"], write={"from-as": elf})
            run("link-object", "ld", ["exit.o", "-o", "linked"], write={"linked": elf})
            run("link-two", "gcc", prefix + ["add.o", "main.o", "-o", "combined"], write={"combined": elf})
            run("compile-two", "gcc", prefix + ["main.c", "add.c", "-o", "built"], write={"built": elf})
            for name in ["from-as", "native-result", "linked", "combined", "built"]:
                if (w / name).is_file():
                    run("run-" + name, w / name, [], rc=42)
                else:
                    record("run-" + name, passed=False, blocked="missing executable")
        elif group == "python":
            for case, code in [
                ("startup", "print(17+25)"),
                ("sqlite-extension", 'import sqlite3;print(sqlite3.connect(":memory:").execute("select 17+25").fetchone()[0])'),
                ("subprocess", 'import subprocess;print(subprocess.check_output(["/bin/echo","42"]).decode().strip())'),
                ("async", "import asyncio;print(asyncio.run(asyncio.sleep(.01,result=42)))"),
                ("thread", "import threading;t=threading.Thread(target=print,args=(42,));t.start();t.join()"),
            ]:
                run(case, "python3", ["-B", "-c", code], b"42\n")
        elif group == "shell":
            (w / "items").write_bytes(b"b\na\nb\n")
            run("sort", "sort", ["items"], b"a\nb\nb\n")
            run("uniq", "uniq", ["-c"], b"      1 a\n      2 b\n", stdin=b"a\nb\nb\n")
            run("count", "wc", ["-l"], b"3\n", stdin=b"b\na\nb\n")
            run("stat", "stat", ["-c", "%s", "items"], b"6\n")
            run("head", "head", ["-n", "2", "items"], b"b\na\n")
            run("ls", "ls", ["-1", "items"], b"items\n")
            run("env", "env", ["/usr/bin/printf", "%s\\n", "42"], b"42\n")
            bash = ["--noprofile", "--norc"]
            run("expand", "bash", bash + ["-c", "a=(17 25); echo $((a[0]+a[1]))"], b"42\n")
            run("pipeline", "bash", bash + ["-o", "pipefail", "-c", "sort items | uniq > result && cat result"],
                b"a\nb\n", write={"result": b"a\nb\n"})
            run("background", "bash", bash + ["-c", '(echo 42 > result2)& pid=$!; wait "$pid" && cat result2'],
                b"42\n", write={"result2": b"42\n"})
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    backend = parser.add_mutually_exclusive_group(required=True)
    backend.add_argument("--native", action="store_true")
    backend.add_argument("--knix", type=Path)
    parser.add_argument("--rootfs", type=Path, required=True)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--prepare", action="store_true")
    parser.add_argument("--jobs", type=int, default=1)
    args = parser.parse_args()
    if args.native and (sys.platform != "linux" or platform.machine() != "x86_64"):
        parser.error("--native requires x86-64 Linux")
    args.rootfs = args.rootfs.resolve()
    if args.knix:
        args.knix = args.knix.resolve()
    if args.prepare:
        if not args.native or args.inputs.exists():
            parser.error("--prepare requires --native and an unused input archive path")
        prepare(args)
    digest = hashlib.sha256(args.inputs.read_bytes()).hexdigest()
    identity = identify(args.knix)
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for group in pool.map(lambda name: run_group(args, name), INPUTS):
            for row in group:
                row.update(**identity, host=platform.system(), backend="native" if args.native else "knix", input_sha256=digest)
                print(json.dumps(row), flush=True)
                results.append(row)
    return int(len(results) != 45 or not all(row["passed"] for row in results))


if __name__ == "__main__":
    sys.exit(main())
