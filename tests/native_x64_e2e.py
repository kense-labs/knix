"""Compare unmodified Debian x86-64 binaries, including exit status and exact output.

Run on the Linux reference with --native, and on each target with --knix PATH.
Use --rootfs for Debian coreutils and --fixtures for make native-x64-fixtures.
Line-delimited JSON includes all timings and file hashes for cross-host comparison.
"""
import argparse
import hashlib
import json
import platform
import statistics
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

from native_x64_host import identify


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def cases(args, data):
    if args.fixtures:
        yield "low", args.fixtures / "low.elf", ["x"], 42, b"hello from knix\n", []
        yield "words", args.fixtures / "words.elf", [], 0, b"", []
        yield "events", args.fixtures / "events.elf", [], 0, b"eventfd epoll ok\n", []
        if args.sysv:
            yield "shm", args.fixtures / "shm.elf", [], 0, b"shared memory 42\n", []
        if args.sockets:
            yield "sockets", args.fixtures / "sockets.elf", [], 0, b"nonblocking tcp ok\nunix socket SIGIO ok\n", []
    if not args.rootfs:
        return
    msg = str(data) if args.native and args.rootfs.resolve() == Path("/") else "/msg"
    for binary, params, rc, output in [
        ("true", [], 0, b""),
        ("false", [], 1, b""),
        ("echo", ["Linux", "42"], 0, b"Linux 42\n"),
        ("printf", ["%02d:%s\\n", "3", "four"], 0, b"03:four\n"),
        ("cat", [msg], 0, data.read_bytes()),
        ("wc", ["-c", msg], 0, ("12 " + msg + "\n").encode()),
        ("head", ["-n", "1", msg], 0, b"hello\n"),
        ("sort", ["-r", msg], 0, b"world\nhello\n"),
        ("uniq", [msg], 0, data.read_bytes()),
        ("uname", ["-s"], 0, b"Linux\n"),
    ]:
        grants = [
            ("/lib64/ld-linux-x86-64.so.2", args.rootfs / "lib64/ld-linux-x86-64.so.2"),
            ("/lib/x86_64-linux-gnu/libc.so.6", args.rootfs / "usr/lib/x86_64-linux-gnu/libc.so.6"),
            ("/msg", data),
        ]
        yield binary, args.rootfs / "usr/bin" / binary, params, rc, output, grants


    if args.apps:
        yield from app_cases(args, data, grants)


def app_cases(args, data, grants):
    # The same unmodified standard library is stored without compression.
    # Python can import it before loading any extension modules.
    archive = data.parent / "usr/lib/python311.zip"
    archive.parent.mkdir(parents=True)
    if args.stdlib_zip:
        archive.write_bytes(args.stdlib_zip.read_bytes())
    else:
        base = args.rootfs / "usr/lib/python3.11"
        if not (base / "encodings/__init__.py").is_file():
            raise FileNotFoundError("Supply the Debian Python 3.11 standard library or --stdlib-zip")
        with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_STORED) as out:
            for item in sorted(base.rglob("*.py")):
                out.writestr(zipfile.ZipInfo(item.relative_to(base).as_posix()), item.read_bytes())
    msg = str(data) if args.native and args.rootfs.resolve() == Path("/") else "/msg"
    libdir = "usr/lib/x86_64-linux-gnu"
    jobs = [
        ("bash-loop", "bash", ["--noprofile", "--norc", "-c",
                              's=0; for n in 12 13 17; do ((s+=n)); done; echo "$s"'],
         b"42\n", ["libtinfo.so.6"]),
        ("git-object", "git", ["hash-object", msg], b"94954abda49de8615a048f8d2e64b5de848e27a1\n",
         ["libpcre2-8.so.0", "libz.so.1"]),
        ("sqlite-transaction", "sqlite3", [":memory:", "CREATE TABLE t(i); BEGIN; INSERT INTO t "
          "VALUES(17),(25); COMMIT; SELECT SUM(i) FROM t;"], b"42\n",
         ["libsqlite3.so.0", "libreadline.so.8", "libz.so.1", "libm.so.6", "libtinfo.so.6"]),
        ("gcc-target", "gcc", ["-dumpmachine"], b"x86_64-linux-gnu\n", []),
        ("python-json", "python3", ["-S", "-c", 'import json; print(sum(json.loads("[17,25]")))'],
         b"42\n", ["libm.so.6", "libz.so.1", "libexpat.so.1"]),
        ("python-pipe", "python3", ["-S", "-c", "import os; r,w=os.pipe2(os.O_NONBLOCK); "
          "os.write(w,b'abc'); print(os.read(r,3).decode())"], b"abc\n",
         ["libm.so.6", "libz.so.1", "libexpat.so.1"]),
    ]
    for name, binary, params, output, libraries in jobs:
        dependencies = list(grants)
        dependencies.extend(("/lib/x86_64-linux-gnu/" + lib, args.rootfs / libdir / lib) for lib in libraries)
        if binary == "python3":
            dependencies.append(("/usr/lib/python311.zip", archive))
        yield name, args.rootfs / "usr/bin" / binary, params, 0, output, dependencies


def check(args, name, image, params, rc, expected, grants):
    result = dict(test=name, host=platform.system(), backend="native" if args.native else "knix",
                  passed=False, ms=[])
    try:
        result["sha256"] = digest(image)
        result["inputs"] = {guest: digest(host) for guest, host in grants}
        cmd = []
        env = {"LC_ALL": "C", "HOME": str(grants[2][1].parent) if grants else "/"}
        if name.startswith("python-"):
            env["PYTHONHOME"] = str(grants[-1][1].parents[1])
        if args.native and grants and args.rootfs.resolve() != Path("/"):
            # Let Linux load PT_INTERP. With an explicit ld.so invocation a
            # re-exec of /proc/self/exe runs the loader with the app's argv.
            cmd = ["bwrap", "--die-with-parent", "--ro-bind", args.rootfs / "usr", "/usr",
                   "--ro-bind", args.rootfs / "lib64", "/lib64", "--symlink", "usr/lib", "/lib",
                   "--symlink", "usr/bin", "/bin", "--proc", "/proc", "--dev", "/dev",
                   "--tmpfs", "/tmp", "--chdir", "/tmp", "--ro-bind", grants[2][1], "/msg"]
            env["HOME"] = "/tmp"
            if name.startswith("python-"):
                env["PYTHONHOME"] = "/py"
                cmd.extend(["--ro-bind", grants[-1][1], "/py/lib/python311.zip"])
            image = Path("/") / image.relative_to(args.rootfs)
            result["launcher"] = "bwrap"
        elif args.knix:
            cmd = [args.knix, "run"]
            if len(grants) > 3 or name == "gcc-target":
                cmd.extend(["--timeout", "20000", "--env", "HOME=/work", "--env", "LC_ALL=C"])
                if name.startswith("python-"):
                    cmd.extend(["--env", "PYTHONHOME=/usr"])
            if name == "sockets":
                cmd.extend(["--net", "loopback"])
            for guest, host in grants:
                cmd.extend(["--ro", guest, host])
            cmd.append("--")
        cmd.extend([image, *params])
        for _ in range(args.repeat):
            start = time.monotonic()
            p = subprocess.run(cmd, input=b"", capture_output=True, timeout=45,
                               env=env if args.native else None)
            result["ms"].append(round((time.monotonic() - start) * 1000, 3))
            result["rc"] = p.returncode
            if p.returncode != rc or p.stdout != expected or p.stderr:
                result.update(expected_rc=rc, expected=repr(expected), stdout=repr(p.stdout[:256]),
                              stderr=repr(p.stderr[:400]))
                return result
        result.update(passed=True, median_ms=statistics.median(result["ms"]))
    except (OSError, subprocess.TimeoutExpired) as error:
        result["error"] = str(error)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    backend = parser.add_mutually_exclusive_group(required=True)
    backend.add_argument("--native", action="store_true")
    backend.add_argument("--knix", type=Path)
    parser.add_argument("--rootfs", type=Path)
    parser.add_argument("--apps", action="store_true", help="add six Debian application checks")
    parser.add_argument("--stdlib-zip", type=Path, help="use this stored Python 3.11 stdlib archive")
    parser.add_argument("--fixtures", type=Path)
    parser.add_argument("--sysv", action="store_true", help="also test shared memory across fork")
    parser.add_argument("--sockets", action="store_true", help="also test TCP and Unix socket flags")
    parser.add_argument("--repeat", type=int, default=1)
    args = parser.parse_args()
    if args.apps and not args.rootfs:
        parser.error("--apps requires --rootfs")
    if args.native and (sys.platform != "linux" or platform.machine() != "x86_64"):
        parser.error("--native requires x86-64 Linux")
    if not (args.rootfs or args.fixtures) or args.repeat < 1 or ((args.sysv or args.sockets) and not args.fixtures):
        parser.error("provide --rootfs or --fixtures, --sysv and --sockets need --fixtures, repeat must be positive")
    if args.knix:
        args.knix = args.knix.resolve()
    identity = identify(args.knix)
    failures = 0
    with tempfile.TemporaryDirectory() as temp:
        data = Path(temp) / "message"
        data.write_bytes(b"hello\nworld\n")
        for case in cases(args, data):
            result = check(args, *case)
            result.update(identity)
            print(json.dumps(result), flush=True)
            failures += not result["passed"]
    return int(failures != 0)


if __name__ == "__main__":
    sys.exit(main())
