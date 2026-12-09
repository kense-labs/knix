"""Exercise the Linux runner with original ELF fixtures."""

import errno
import os
from pathlib import Path
import platform
import resource
import select
import shlex
import shutil
import signal
import socket
import subprocess
from tempfile import TemporaryDirectory
import time

from fixtures.build import build as build_k_fixture

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build"
FIXTURES = BUILD / "fixtures"
CC = shlex.split(os.environ.get("CC", "cc"))
K = os.environ.get("K", "k")
KFLAGS = shlex.split(os.environ.get("KFLAGS", "--offline"))
LIBC_FIXTURES = (
    ("tls", "tls.k", b"static ELF with TLS passed\n", ()),
    ("clocks", "clocks.k", b"clock contracts passed\n", ()),
    ("pthread", "thread_condition.k", b"guest pthread condition and join passed\n", ()),
    ("robust-futex", "robust_mutex.k", b"guest robust futex recovery passed\n", ()),
)
if platform.machine() == "aarch64":
    LIBC_FIXTURES += (("signals", "signal_stack.k", b"guest caught and returned from its signal\n", ()),)


def build_fixture(name, source=None, flags=()):
    executable = FIXTURES / name
    subprocess.run(
        [*CC, "-nostdlib", "-static", "-no-pie", "-Wl,-e,_start", *flags,
         ROOT / "tests" / "fixtures" / f"{source or name}.S", "-o", executable],
        check=True,
    )
    return executable


def invoke(*args):
    return subprocess.run([BUILD / "knix", *args], capture_output=True, timeout=12)


def check_entropy():
    fixture = build_k_fixture(ROOT / "tests" / "fixtures" / "entropy.k", FIXTURES / "entropy", K, CC, KFLAGS)
    native = subprocess.run([fixture], capture_output=True, timeout=5)
    guest = invoke("run", "--", fixture)
    assert native.returncode == guest.returncode == 42, (native, guest)
    assert native.stdout == guest.stdout == b"entropy contracts passed\n", (native, guest)
    assert native.stderr == guest.stderr == b"", (native, guest)


def compile_libc_fixture(source, binary, compiler, options, mode):
    source = ROOT / "tests" / "fixtures" / source
    build_k_fixture(source, binary, K, (*compiler, *options), KFLAGS, libc=mode)


def check_bootstrap_location(expected_stdout, *args):
    with TemporaryDirectory(prefix="knix runner ") as directory:
        controller = Path(directory) / "renamed-knix-controller"
        shutil.copy2(BUILD / "knix", controller)
        command = [controller, "run", *args]
        result = subprocess.run(command, capture_output=True, timeout=8)
        assert result.returncode == 125 and not result.stdout, result
        assert f"cannot prepare guest process (errno {errno.ENOEXEC})".encode() in result.stderr, result
        (Path(directory) / "knix-bootstrap").symlink_to(BUILD / "knix-bootstrap")
        result = subprocess.run(command, capture_output=True, timeout=8)
        assert result.returncode == 42 and result.stdout == expected_stdout and not result.stderr, result


def check_fork_failure(guest):
    # CAP_SYS_ADMIN and CAP_SYS_RESOURCE bypass RLIMIT_NPROC.
    capabilities = int(process_status(Path("/proc/self"))["CapEff"], 16)
    if os.getuid() == 0 or capabilities & ((1 << 21) | (1 << 24)):
        return

    def deny_fork():
        resource.setrlimit(resource.RLIMIT_NPROC, (0, 0))

    result = subprocess.run([BUILD / "knix", "run", "--", guest], preexec_fn=deny_fork,
                            capture_output=True, timeout=5)
    expected = f"knix: cannot prepare guest process (errno {errno.EAGAIN})\n".encode()
    assert result.returncode == 125 and not result.stdout and result.stderr == expected, result


def process_status(process):
    fields = {}
    for line in (process / "status").read_text().splitlines():
        key, _, value = line.partition(":")
        fields[key] = value.strip()
    return fields


def check_controller_exit(*args, minimum_threads=1):
    command = [BUILD / "knix", "run", "--", *args]
    with (
        open(os.devnull, "rb") as first,
        open(os.devnull, "rb") as second,
        subprocess.Popen(command, pass_fds=(first.fileno(), second.fileno())) as controller,
    ):
        controller_process = Path(f"/proc/{controller.pid}")
        children = controller_process / "task" / str(controller.pid) / "children"
        inherited_filters = process_status(controller_process).get("Seccomp_filters")
        expected_filters = str(int(inherited_filters) + 1) if inherited_filters is not None else None
        deadline = time.monotonic() + 3
        try:
            while time.monotonic() < deadline:
                observed = children.read_text().split()
                if observed:
                    process = Path(f"/proc/{observed[0]}")
                    task_count = len(list((process / "task").iterdir()))
                    status = process_status(process)
                    filter_installed = status["Seccomp"] == "2" and (
                        expected_filters is None or status.get("Seccomp_filters") == expected_filters
                    )
                    if (task_count >= minimum_threads and not any((process / "fd").iterdir())
                            and filter_installed and status["NoNewPrivs"] == "1"
                            and status["TracerPid"] == str(controller.pid)):
                        break
                time.sleep(0.01)
            else:
                raise AssertionError("worker did not reach the traced, filtered state with an empty descriptor table")

            worker = os.pidfd_open(int(observed[0]))
            try:
                controller.kill()
                controller.wait(timeout=3)
                assert select.select([worker], [], [], 3)[0], "worker survived controller exit"
            finally:
                os.close(worker)
        finally:
            if controller.poll() is None:
                controller.kill()
                controller.wait(timeout=3)


def check_output_limits():
    quota = build_fixture("quota")
    completed = subprocess.run(
        [BUILD / "knix", "run", "--", quota],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=12,
    )
    assert completed.returncode == 0 and not completed.stderr, completed

    with subprocess.Popen(
        [BUILD / "knix", "run", "--", quota], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    ) as runner:
        try:
            assert runner.wait(timeout=10) == 124, "blocked pipe missed the guest deadline"
            assert b"timed out" in runner.stderr.read()
        finally:
            if runner.poll() is None:
                runner.kill()
                runner.wait(timeout=3)


def check_stream_outputs(expected_stdout, *args):
    command = [BUILD / "knix", "run", *args]

    reader, writer = socket.socketpair()
    with reader:
        reader.settimeout(5)
        with writer:
            result = subprocess.run(command, stdout=writer, stderr=subprocess.PIPE, timeout=12)
        assert result.returncode == 42 and not result.stderr, result
        with reader.makefile("rb") as received:
            assert received.read() == expected_stdout, result

    read_end, write_end = os.pipe()
    os.close(read_end)
    with os.fdopen(write_end, "wb") as closed_pipe:
        result = subprocess.run(command, stdout=closed_pipe, stderr=subprocess.PIPE, timeout=12)
    assert result.returncode == 99 and not result.stderr, result


def check_nonregular_grant(guest):
    with TemporaryDirectory(prefix="knix file grant ") as directory:
        fifo = Path(directory) / "input"
        os.mkfifo(fifo)
        for source in (Path(directory), fifo):
            result = invoke("run", "--ro", "/input", source, "--", guest)
            assert result.returncode == 126 and b"invalid read-only file grant" in result.stderr, result


def check_static_musl():
    compiler = os.environ.get("MUSL_CC") or shutil.which("musl-gcc")
    if not compiler:
        print("static musl check skipped because musl-gcc is unavailable")
        return
    clone3 = ("clone3", "clone3.k", b"guest clone3 threads and ABI passed\n", ())
    for name, source, output, options in (*LIBC_FIXTURES, clone3):
        binary = FIXTURES / f"musl-{name}"
        compile_libc_fixture(source, binary, shlex.split(compiler), options, "static")
        native = subprocess.run([binary], capture_output=True, timeout=5)
        guest = invoke("run", "--", binary)
        assert guest.returncode == 42 and guest.stdout == output and not guest.stderr, guest
        if name == "clone3" and native.returncode == 77:
            print("native clone3 comparison skipped because the syscall is unavailable")
        else:
            assert native.returncode == 42 and native.stdout == output and not native.stderr, native

    binary = FIXTURES / "musl-directories"
    compile_libc_fixture("directories.k", binary, shlex.split(compiler), (), "static")
    with TemporaryDirectory(prefix="knix-directories-") as scratch:
        root = Path(scratch)
        (root / "sub").mkdir()
        grants = []
        for name in ("top", "sub/one", "sub/two"):
            (root / name).write_bytes(b"abcdef")
            grants.extend(("--ro", f"/tree/{name}", root / name))
        native = subprocess.run([binary, root], capture_output=True, timeout=5)
        guest = invoke("run", *grants, "--", binary, "/tree", "guest")
        assert native.returncode == guest.returncode == 42, (native, guest)
        assert native.stdout == guest.stdout == b"guest directory snapshots passed\n", (native, guest)


def check_interpreter():
    source = ROOT / "tests" / "fixtures"
    interpreter = FIXTURES / "interpreter.so"
    binary = FIXTURES / "dynamic-entry"
    subprocess.run(
        [*CC, "-nostdlib", "-shared", "-Wl,-e,_start", source / "interpreter.S", "-o", interpreter],
        check=True,
    )
    subprocess.run(
        [*CC, "-nostdlib", "-no-pie", "-Wl,-e,_start", f"-Wl,--dynamic-linker,{interpreter}",
         source / "dynamic_entry.S", "-Wl,--no-as-needed", interpreter, "-o", binary],
        check=True,
    )
    native = subprocess.run([binary], capture_output=True, timeout=5)
    guest = invoke("run", "--ro", interpreter, interpreter, "--", binary)
    denied = invoke("run", "--", binary)
    assert native.returncode == guest.returncode == 42, (native, guest)
    assert native.stdout == guest.stdout == b"ELF interpreter handoff passed\n", (native, guest)
    assert denied.returncode == 126 and b"requires a read-only file grant" in denied.stderr, denied


def check_dynamic_glibc():
    ldd = shutil.which("ldd")
    if not ldd:
        return
    loader = "ld-linux-aarch64.so.1" if platform.machine() == "aarch64" else "ld-linux-x86-64.so.2"
    for name, source, output, options in LIBC_FIXTURES:
        binary = FIXTURES / f"glibc-{name}"
        compile_libc_fixture(source, binary, CC, options, "dynamic")
        libraries = {}
        result = subprocess.run([ldd, binary], capture_output=True, text=True, timeout=5, check=True)
        for line in result.stdout.splitlines():
            fields = line.split()
            if fields and fields[0].startswith("/"):
                libraries[Path(fields[0]).name] = fields[0]
            elif len(fields) >= 3 and fields[1] == "=>" and fields[2].startswith("/"):
                libraries[fields[0]] = fields[2]
        if not {loader, "libc.so.6"}.issubset(libraries):
            print("dynamic glibc check skipped because the C compiler uses a different runtime")
            return
        grants = [word for path in libraries.values() for word in ("--ro", path, path)]
        native = subprocess.run([binary], capture_output=True, timeout=5)
        guest = invoke("run", *grants, "--", binary)
        assert native.returncode == guest.returncode == 42, (native, guest)
        assert native.stdout == guest.stdout == output, (native, guest)
        assert native.stderr == guest.stderr == b"", (native, guest)

        # Also verify dynamic glibc execution via zero-copy --ro-dir mounts (no --ro file grants).
        candidates = sorted(
            {str(Path(p).parent) for p in libraries.values()}
            | {str(Path(os.path.realpath(p)).parent) for p in libraries.values()}
        )
        mount_dirs = []
        for directory in candidates:
            if directory != "/" and not any(directory == m or directory.startswith(m + "/") for m in mount_dirs):
                mount_dirs.append(directory)
        dir_grants = [word for d in mount_dirs for word in ("--ro-dir", d, d)]
        mounted_guest = invoke("run", *dir_grants, "--", binary)
        assert mounted_guest.returncode == 42, (dir_grants, mounted_guest)
        assert mounted_guest.stdout == output and mounted_guest.stderr == b"", mounted_guest


def collect_ro_dir_grants(binary):
    ldd = shutil.which("ldd")
    if not ldd:
        return None
    loader = "ld-linux-aarch64.so.1" if platform.machine() == "aarch64" else "ld-linux-x86-64.so.2"
    libraries = {}
    result = subprocess.run([ldd, binary], capture_output=True, text=True, timeout=5, check=True)
    for line in result.stdout.splitlines():
        fields = line.split()
        if fields and fields[0].startswith("/"):
            libraries[Path(fields[0]).name] = fields[0]
        elif len(fields) >= 3 and fields[1] == "=>" and fields[2].startswith("/"):
            libraries[fields[0]] = fields[2]
    if not {loader, "libc.so.6"}.issubset(libraries):
        return None
    candidates = sorted(
        {str(Path(p).parent) for p in libraries.values()}
        | {str(Path(os.path.realpath(p)).parent) for p in libraries.values()}
    )
    mount_dirs = []
    for directory in candidates:
        if directory != "/" and not any(directory == m or directory.startswith(m + "/") for m in mount_dirs):
            mount_dirs.append(directory)
    return [word for d in mount_dirs for word in ("--ro-dir", d, d)]


def check_real_workloads():
    # 1. Run real host coreutils (/usr/bin/echo and /usr/bin/cat) purely via --ro-dir mounts.
    for tool in ("/usr/bin/echo", "/usr/bin/cat"):
        if not Path(tool).is_file():
            continue
        dir_grants = collect_ro_dir_grants(tool)
        if dir_grants is None:
            return
        if tool.endswith("/echo"):
            guest = invoke("run", "--mem-limit", "128", "--max-fds", "128", *dir_grants, "--", tool, "knix", "real", "echo")
            assert guest.returncode == 0 and guest.stdout == b"knix real echo\n" and guest.stderr == b"", guest
        else:
            with TemporaryDirectory(prefix="knix-real-cat-") as scratch:
                root = Path(scratch)
                payload = b"line1\nline2\nknix-ro-dir-cat\n"
                (root / "sample.txt").write_bytes(payload)
                guest = invoke(
                    "run", "--mem-limit", "128", "--max-fds", "128", *dir_grants,
                    "--ro-dir", "/data", root, "--", tool, "/data/sample.txt",
                )
                assert guest.returncode == 0 and guest.stdout == payload and guest.stderr == b"", guest

    # 2. Run a real dynamic glibc C workload (16 MiB malloc, qsort, stdio fseek/fread, opendir/readdir,
    #    clock_gettime, getuid/getgid) purely via --ro-dir + --mem-limit 128.
    source = FIXTURES / "real_workload.c"
    binary = FIXTURES / "real_workload"
    source.write_text(
        "#include <dirent.h>\n"
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n"
        "#include <string.h>\n"
        "#include <time.h>\n"
        "#include <unistd.h>\n"
        "static int cmp_int(const void *a, const void *b) {\n"
        "    int x = *(const int *)a, y = *(const int *)b;\n"
        "    return (x > y) - (x < y);\n"
        "}\n"
        "int main(int argc, char **argv) {\n"
        "    if (argc < 2) return 2;\n"
        "    size_t n = 1024 * 1024;\n"
        "    int *buf = (int *)malloc(n * sizeof(int));\n"
        "    if (!buf) return 3;\n"
        "    for (size_t i = 0; i < n; i++) buf[i] = (int)((i * 2654435761u) & 0xffffu);\n"
        "    qsort(buf, 4096, sizeof(int), cmp_int);\n"
        "    for (int i = 1; i < 4096; i++) if (buf[i - 1] > buf[i]) return 4;\n"
        "    long long sum = 0;\n"
        "    for (int i = 0; i < 4096; i++) sum += buf[i];\n"
        "    free(buf);\n"
        "    DIR *d = opendir(argv[1]);\n"
        "    if (!d) return 5;\n"
        "    int count = 0;\n"
        "    struct dirent *e;\n"
        "    while ((e = readdir(d)) != NULL) {\n"
        "        if (strcmp(e->d_name, \"a.txt\") == 0 || strcmp(e->d_name, \"b.txt\") == 0) count++;\n"
        "    }\n"
        "    closedir(d);\n"
        "    char path[256];\n"
        "    snprintf(path, sizeof(path), \"%s/a.txt\", argv[1]);\n"
        "    FILE *f = fopen(path, \"rb\");\n"
        "    if (!f) return 6;\n"
        "    if (fseek(f, 4, SEEK_SET) != 0) return 7;\n"
        "    char tail[16] = {0};\n"
        "    size_t got = fread(tail, 1, 5, f);\n"
        "    fclose(f);\n"
        "    struct timespec ts;\n"
        "    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0 || ts.tv_sec < 0) return 8;\n"
        "    printf(\"sum=%lld files=%d tail=%.*s uid=%u\\n\", sum, count, (int)got, tail, (unsigned)getuid());\n"
        "    return 0;\n"
        "}\n"
    )
    subprocess.run([*CC, "-O2", source, "-o", binary], check=True)
    dir_grants = collect_ro_dir_grants(binary)
    if dir_grants is None:
        return
    with TemporaryDirectory(prefix="knix-real-work-") as scratch:
        root = Path(scratch)
        (root / "a.txt").write_bytes(b"0123hello999")
        (root / "b.txt").write_bytes(b"world")
        guest = invoke(
            "run", "--mem-limit", "128", "--max-fds", "128", "--uid", "1000", "--gid", "1000",
            *dir_grants, "--ro-dir", "/corpus", root, "--", binary, "/corpus",
        )
        native = subprocess.run([binary, root], capture_output=True, timeout=5)
        assert native.returncode == 0 and guest.returncode == 0, (native, guest)
        # Compare deterministic prefix (sum, files, tail) and verify virtual uid=1000.
        expected_prefix = native.stdout.split(b" uid=")[0]
        assert guest.stdout == expected_prefix + b" uid=1000\n" and guest.stderr == b"", (native, guest)


def check_ro_dir():
    with TemporaryDirectory(prefix="knix-ro-dir-") as scratch:
        root = Path(scratch)
        (root / "sub").mkdir()
        for name in ("top", "sub/one", "sub/two"):
            (root / name).write_bytes(b"abcdef")
        os.symlink("sub/one", root / "alias")
        os.symlink("../../../../../../etc/passwd", root / "escape")

        if platform.machine() != "aarch64":
            files = build_fixture("files")
            guest = invoke("run", "--ro-dir", "/mnt", root, "--", files, "/mnt/top")
            assert guest.returncode == 0 and guest.stdout == b"file contracts passed\n", guest
            # Internal symlink resolves inside mount; escaping symlink cannot leave virtual "/".
            alias = invoke("run", "--ro-dir", "/mnt", root, "--", files, "/mnt/alias")
            assert alias.returncode == 0 and alias.stdout == b"file contracts passed\n", alias
            escaped = invoke("run", "--ro-dir", "/mnt", root, "--", files, "/mnt/escape")
            assert escaped.returncode == 99, escaped
            # Private file mapping over --ro-dir works without host fds in child.
            file_pages = build_fixture("file_pages")
            mapped = invoke("run", "--ro-dir", "/mnt", root, "--", file_pages, "/mnt/top")
            assert mapped.returncode == 0 and mapped.stdout == b"private file mapping passed\n", mapped
            assert (root / "top").read_bytes() == b"abcdef"
            # Reject invalid or overlapping --ro-dir grants cleanly.
            for bad in (
                ("--ro-dir", "/", root),
                ("--ro-dir", "/mnt", root / "missing"),
                ("--ro-dir", "/mnt", root, "--ro-dir", "/mnt/sub", root / "sub"),
                ("--ro", "/mnt/top", root / "top", "--ro-dir", "/mnt", root),
            ):
                rejected = invoke("run", *bad, "--", files, "/mnt/top")
                assert rejected.returncode == 126, (bad, rejected)

        musl_dirs = FIXTURES / "musl-directories"
        if musl_dirs.is_file():
            # Clean tree without extra symlink entries for directories.k exact listing check.
            with TemporaryDirectory(prefix="knix-ro-dir-tree-") as tree_dir:
                tree = Path(tree_dir)
                (tree / "sub").mkdir()
                for name in ("top", "sub/one", "sub/two"):
                    (tree / name).write_bytes(b"abcdef")
                guest_dirs = invoke("run", "--ro-dir", "/tree", tree, "--", musl_dirs, "/tree")
                assert guest_dirs.returncode == 42 and guest_dirs.stdout == b"guest directory snapshots passed\n", guest_dirs


def check_x86_64():
    hello = build_fixture("hello")
    check_fork_failure(hello)
    check_nonregular_grant(hello)
    check_bootstrap_location(b"hello from knix\n", "--", hello, "x")
    inspected = invoke("inspect", hello)
    assert inspected.returncode == 0, inspected
    assert b"segments=" in inspected.stdout, inspected
    completed = invoke("run", "--", hello, "x")
    assert completed.returncode == 42, completed
    assert completed.stdout == b"hello from knix\n" and not completed.stderr, completed
    scaled = invoke("run", "--mem-limit", "128", "--max-fds", "128", "--max-procs", "12", "--", hello, "x")
    assert scaled.returncode == 42 and scaled.stdout == b"hello from knix\n", scaled
    bad_quota = invoke("run", "--mem-limit", "0", "--", hello, "x")
    assert bad_quota.returncode == 2, bad_quota
    check_stream_outputs(b"hello from knix\n", "--", hello, "x")

    malformed = FIXTURES / "malformed"
    malformed.write_bytes(b"\x7fELF")
    rejected = invoke("run", "--", malformed)
    assert rejected.returncode == 126 and b"malformed ELF" in rejected.stderr, rejected

    signaled = invoke("run", "--", build_fixture("fault"))
    assert signaled.returncode == 132, signaled
    loop = build_fixture("loop")
    timed = invoke("run", "--", loop)
    assert timed.returncode == 124 and b"timed out" in timed.stderr, timed

    contents = FIXTURES / "data"
    contents.write_bytes(b"abcdef")
    files = build_fixture("files")
    native = subprocess.run([files, contents], capture_output=True, timeout=5)
    guest = invoke("run", "--ro", "/input", contents, "--", files, "/input")
    assert native.returncode == guest.returncode == 0, (native, guest)
    assert native.stdout == guest.stdout == b"file contracts passed\n", (native, guest)
    assert native.stderr == guest.stderr == b"", (native, guest)
    short = build_fixture("short_read")
    native_short = subprocess.run([short, contents], capture_output=True, timeout=5)
    guest_short = invoke("run", "--ro", "/input", contents, "--", short, "/input")
    assert native_short.returncode == guest_short.returncode == 0, (native_short, guest_short)
    assert native_short.stdout == guest_short.stdout == b"ab", (native_short, guest_short)
    pages = build_fixture("pages")
    native_pages = subprocess.run([pages], capture_output=True, timeout=5)
    guest_pages = invoke("run", "--", pages)
    assert native_pages.returncode == guest_pages.returncode == 0, (native_pages, guest_pages)
    assert native_pages.stdout == guest_pages.stdout == b"ok", (native_pages, guest_pages)
    protected = build_fixture("protected_page")
    native_protected = subprocess.run([protected], capture_output=True, timeout=5)
    guest_protected = invoke("run", "--", protected)
    assert native_protected.returncode == -signal.SIGSEGV, native_protected
    assert guest_protected.returncode == 128 + signal.SIGSEGV, guest_protected
    file_pages = build_fixture("file_pages")
    native_mapping = subprocess.run([file_pages, contents], capture_output=True, timeout=5)
    guest_mapping = invoke("run", "--ro", "/input", contents, "--", file_pages, "/input")
    assert native_mapping.returncode == guest_mapping.returncode == 0, (native_mapping, guest_mapping)
    assert native_mapping.stdout == guest_mapping.stdout == b"private file mapping passed\n"
    assert contents.read_bytes() == b"abcdef"
    signals = build_fixture("signals")
    native_signals = subprocess.run([signals], capture_output=True, timeout=5)
    guest_signals = invoke("run", "--", signals)
    assert native_signals.returncode == guest_signals.returncode == 42, (native_signals, guest_signals)
    assert native_signals.stdout == guest_signals.stdout == b"guest signal delivery passed\n"
    threads = build_fixture("threads")
    native_threads = subprocess.run([threads], capture_output=True, timeout=5)
    guest_threads = invoke("run", "--", threads)
    assert native_threads.returncode == guest_threads.returncode == 42, (native_threads, guest_threads)
    assert native_threads.stdout == guest_threads.stdout == b"guest threads and TLS passed\n"
    thread_exit = build_fixture("thread_exit")
    native_exit = subprocess.run([thread_exit], capture_output=True, timeout=5)
    guest_exit = invoke("run", "--", thread_exit)
    assert native_exit.returncode == guest_exit.returncode == 17, (native_exit, guest_exit)
    assert native_exit.stdout == guest_exit.stdout == b"guest group outlived its leader\n"
    check_controller_exit(thread_exit, "loop", minimum_threads=2)
    futex = build_fixture("futex")
    native_futex = subprocess.run([futex], capture_output=True, timeout=5)
    guest_futex = invoke("run", "--", futex)
    assert native_futex.returncode == guest_futex.returncode == 42, (native_futex, guest_futex)
    assert native_futex.stdout == guest_futex.stdout == b"guest futex wait and wake passed\n"
    futex_signal = build_fixture("futex_signal")
    for options in ((), ("restart",)):
        native_interrupt = subprocess.run([futex_signal, *options], capture_output=True, timeout=5)
        guest_interrupt = invoke("run", "--", futex_signal, *options)
        assert native_interrupt.returncode == guest_interrupt.returncode == 42, (native_interrupt, guest_interrupt)
        assert native_interrupt.stdout == guest_interrupt.stdout == b"guest futex signal passed\n"
    policy = invoke("run", "--ro", "/input", contents, "--", build_fixture("policy"))
    assert policy.returncode == 0 and policy.stderr == b"", policy
    check_controller_exit(loop)
    check_output_limits()
    check_interpreter()


def check_aarch64():
    hello = build_fixture("hello-arm64", "hello_arm64")
    check_fork_failure(hello)
    check_nonregular_grant(hello)
    inspected = invoke("inspect", hello)
    assert inspected.returncode == 0 and b"machine=aarch64" in inspected.stdout, inspected

    contents = FIXTURES / "data"
    contents.write_bytes(b"abcdef")
    check_bootstrap_location(b"hello from knix on aarch64\n", "--ro", "/input", contents, "--", hello, "/input")
    native = subprocess.run([hello, contents], capture_output=True, timeout=5)
    guest = invoke("run", "--ro", "/input", contents, "--", hello, "/input")
    assert native.returncode == guest.returncode == 42, (native, guest)
    assert native.stdout == guest.stdout == b"hello from knix on aarch64\n", (native, guest)
    check_stream_outputs(b"hello from knix on aarch64\n", "--ro", "/input", contents, "--", hello, "/input")
    denied = invoke("run", "--", hello, contents)
    assert denied.returncode == 98, denied
    network = build_fixture("network-arm64", "hello_arm64", ("-DNETWORK=1",))
    native_network = subprocess.run([network], capture_output=True, timeout=5)
    guest_network = invoke("run", "--", network)
    assert native_network.returncode == 0 and guest_network.returncode == 42, (native_network, guest_network)

    fault = build_fixture("fault-arm64", "hello_arm64", ("-DFAULT=1",))
    signaled = invoke("run", "--", fault)
    assert signaled.returncode == 132, signaled
    loop = build_fixture("loop-arm64", "hello_arm64", ("-DLOOP=1",))
    timed = invoke("run", "--", loop)
    assert timed.returncode == 124 and b"timed out" in timed.stderr, timed
    check_controller_exit(loop)


if __name__ == "__main__":
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    FIXTURES.mkdir(parents=True, exist_ok=True)
    if platform.machine() == "aarch64":
        check_aarch64()
    else:
        check_x86_64()
    check_entropy()
    check_static_musl()
    check_ro_dir()
    check_dynamic_glibc()
    check_real_workloads()
    print("Linux ELF runner integration passed")
