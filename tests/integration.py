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

import apps as app_report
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


def check_device_projection():
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        fixture = build_k_fixture(ROOT / "tests/fixtures/device_projection.k",
                                  root / "device-projection", K, CC, KFLAGS)
        upper, shm = root / "upper", root / "shm"
        (upper / "dev").mkdir(parents=True)
        shm.mkdir()
        log = upper / "dev/termination-log"
        log.write_bytes(b"prior")
        guest = invoke("run", "--rw-dir", "/dev/shm", shm, "--rw-dir", "/", upper, "--", fixture)
        assert guest.returncode == 42, guest
        assert not (upper / "dev/new").exists()
        assert log.read_bytes() == b"ok" and (shm / "shared").is_file()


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


def check_termination(binary):
    for mode, expected in (("default", 143), ("handler", 42), ("ignore", 9)):
        with subprocess.Popen([BUILD / "knix", "run", "--", binary, mode],
                              stdout=subprocess.PIPE, start_new_session=True) as runner:
            try:
                assert select.select([runner.stdout], [], [], 5)[0], mode
                assert runner.stdout.readline() == b"ready\n", mode
                os.killpg(runner.pid, signal.SIGTERM)
                assert runner.wait(timeout=2) == expected, (mode, runner.returncode)
            finally:
                if runner.poll() is None:
                    runner.kill()
                    runner.wait()


def build_termination(binary, compiler, *, static=True):
    flags = ["-static"] if static else []
    subprocess.run([*compiler, *flags, "-no-pie", "-x", "c", "-", "-o", binary],
                   check=True, text=True, input=r"""
#include <signal.h>
#include <unistd.h>
static void done(int sig) { _exit(sig == SIGTERM ? 42 : 1); }
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    if (*argv[1] == '/') {
        execl(argv[1], argv[1], "handler", (char *)0);
        return 4;
    }
    if (*argv[1] == 'h') signal(SIGTERM, done);
    if (*argv[1] == 'i') signal(SIGTERM, SIG_IGN);
    if (write(1, "ready\n", 6) != 6) return 3;
    if (*argv[1] == 'i') usleep(250000);
    else sleep(30);
    return 9;
}
""")


def check_image_residency():
    # An unmapped ELF trailer increases loader scratch, never guest memory.
    # Measure just the supervisor, once the guest is running and can take SIGTERM.
    with TemporaryDirectory(prefix="knix-image-") as folder:
        small = Path(folder) / "small"
        large = Path(folder) / "large"
        build_termination(small, CC, static=False)
        grants = collect_ro_dir_grants(small)
        if not grants:
            print("image residency check skipped without dynamic glibc")
            return
        shutil.copy(small, large)
        os.truncate(large, small.stat().st_size + (8 << 20))

        def sample(binary, replace):
            args = [small, "/images/" + binary.name] if replace else [binary, "handler"]
            cmd = [BUILD / "knix", "run", *grants, "--ro-dir", "/images", folder, "--", *args]
            with subprocess.Popen(cmd, stdout=subprocess.PIPE, start_new_session=True) as runner:
                try:
                    assert select.select([runner.stdout], [], [], 5)[0]
                    assert runner.stdout.readline() == b"ready\n", args
                    fields = Path(f"/proc/{runner.pid}/smaps_rollup").read_text().splitlines()
                    kib = next(int(line.split()[1]) for line in fields if line.startswith("Anonymous:"))
                    os.killpg(runner.pid, signal.SIGTERM)
                    assert runner.wait(timeout=3) == 42
                    return kib
                finally:
                    if runner.poll() is None:
                        runner.kill()
                        runner.wait()

        for replace in (False, True):
            base = sample(small, replace)
            padded = sample(large, replace)
            assert padded - base < 2048, (replace, base, padded)
            print("supervisor anonymous KiB", "execve" if replace else "launch", base, padded)


def check_static_musl():
    compiler = os.environ.get("MUSL_CC") or shutil.which("musl-gcc")
    if not compiler:
        print("static musl check skipped because musl-gcc is unavailable")
        return
    termination = FIXTURES / "musl-termination"
    build_termination(termination, shlex.split(compiler))
    check_termination(termination)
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

    status = FIXTURES / "proc-status"
    subprocess.run([*shlex.split(compiler), "-static", "-O2", ROOT / "tests/fixtures/proc_status.c",
                    "-o", status], check=True)
    with TemporaryDirectory(prefix="knix-proc-") as scratch:
        grant = Path(scratch) / "one"
        for data in (None, b"", b"abcdef"):
            grant.write_bytes(data or b"")
            for identity in ((), ("--uid", "1234", "--gid", "4321"), ("--uid", "0", "--gid", "41")):
                args = ("--ro", "/input", grant) if data is not None else ()
                result = invoke("run", *identity, *args, "--", status)
                assert result.returncode == 0 and not result.stderr, result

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
        with apps.case("coreutils", Path(tool).name):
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
                    # Rebind /data/sub to the parent. The longest prefix must win in either order.
                    child = root / "sub"
                    child.mkdir()
                    (child / "sample.txt").write_bytes(b"nested\n")
                    parent_grant = ("--ro-dir", "/data", root)
                    child_grant = ("--ro-dir", "/data/sub", root)
                    for mounts in (parent_grant + child_grant, child_grant + parent_grant):
                        result = invoke("run", "--mem-limit", "128", *dir_grants, *mounts,
                                        "--", tool, "/data/sample.txt", "/data/sub/sample.txt")
                        assert result.returncode == 0 and result.stdout == payload * 2 and not result.stderr, result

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


def check_rw_workspace():
    source = FIXTURES / "rw_workspace.c"
    binary = FIXTURES / "rw_workspace"
    source.write_text(
        "#define _GNU_SOURCE\n"
        "#include <errno.h>\n"
        "#include <fcntl.h>\n"
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n"
        "#include <string.h>\n"
        "#include <sys/mman.h>\n"
        "#include <sys/stat.h>\n"
        "#include <sys/statfs.h>\n"
        "#include <sys/uio.h>\n"
        "#include <unistd.h>\n"
        "#define CHECK(cond, code) do { if (!(cond)) { fprintf(stderr, \"fail %d errno=%d\\n\", (code), errno); return (code); } } while (0)\n"
        "int main(void) {\n"
        "    char buf[256];\n"
        "    CHECK(getcwd(buf, sizeof(buf)) != NULL && strcmp(buf, \"/\") == 0, 1);\n"
        "    CHECK(chdir(\"/work\") == 0, 2);\n"
        "    CHECK(getcwd(buf, sizeof(buf)) != NULL && strcmp(buf, \"/work\") == 0, 3);\n"
        "    CHECK(mkdir(\"/work\", 0755) == -1 && errno == EEXIST, 4);\n"
        "    CHECK(mkdir(\"sub/\", 0755) == 0, 5);\n"
        "    CHECK(mkdir(\"missing/.\", 0755) == -1 && errno == ENOENT, 6);\n"
        "    int work_fd = open(\"/work\", O_RDONLY | O_DIRECTORY | O_CLOEXEC);\n"
        "    CHECK(work_fd >= 0, 7);\n"
        "    CHECK(chdir(\"sub\") == 0 && getcwd(buf, sizeof(buf)) != NULL && strcmp(buf, \"/work/sub\") == 0, 8);\n"
        "    CHECK(fchdir(work_fd) == 0 && getcwd(buf, sizeof(buf)) != NULL && strcmp(buf, \"/work\") == 0, 9);\n"
        "    close(work_fd);\n"
        "\n"
        "    mode_t prev = umask(0);\n"
        "    CHECK(prev == 0022, 10);\n"
        "    int fd = open(\"f1\", O_CREAT | O_EXCL | O_RDWR, 0666);\n"
        "    CHECK(fd >= 0, 11);\n"
        "    CHECK(open(\"f1\", O_CREAT | O_EXCL | O_RDWR, 0666) == -1 && errno == EEXIST, 12);\n"
        "    struct stat st;\n"
        "    CHECK(fstat(fd, &st) == 0 && (st.st_mode & 0777) == 0666 && st.st_size == 0, 13);\n"
        "    umask(0022);\n"
        "\n"
        "    struct iovec wiov[2] = { { (void *)\"hello \", 6 }, { (void *)\"knix\", 4 } };\n"
        "    CHECK(writev(fd, wiov, 2) == 10, 14);\n"
        "    CHECK(pwrite(fd, \"!\", 1, 10) == 1, 15);\n"
        "    CHECK(lseek(fd, 0, SEEK_END) == 11, 16);\n"
        "    CHECK(fcntl(fd, F_SETFL, O_APPEND) == 0, 17);\n"
        "    CHECK(lseek(fd, 0, SEEK_SET) == 0, 18);\n"
        "    CHECK(write(fd, \"\\n\", 1) == 1, 19);\n"
        "    CHECK(fstat(fd, &st) == 0 && st.st_size == 12, 20);\n"
        "    struct statx sx;\n"
        "    CHECK(statx(AT_FDCWD, \"f1\", 0, STATX_BASIC_STATS, &sx) == 0 && sx.stx_size == 12, 21);\n"
        "    struct flock fl = { .l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 0 };\n"
        "    CHECK(fcntl(fd, F_SETLK, &fl) == 0, 22);\n"
        "    CHECK(fcntl(fd, F_GETLK, &fl) == 0 && fl.l_type == F_UNLCK, 23);\n"
        "    CHECK(fsync(fd) == 0 && fdatasync(fd) == 0, 24);\n"
        "\n"
        "    // noexec enforced on /work mmap, while PROT_READ private map sees live writes.\n"
        "    void *bad = mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);\n"
        "    CHECK(bad == MAP_FAILED && errno == EACCES, 25);\n"
        "    char *ro_map = (char *)mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);\n"
        "    CHECK(ro_map != MAP_FAILED && memcmp(ro_map, \"hello knix!\\n\", 12) == 0, 26);\n"
        "    munmap(ro_map, 4096);\n"
        "\n"
        "    CHECK(ftruncate(fd, 5) == 0 && fstat(fd, &st) == 0 && st.st_size == 5, 27);\n"
        "    CHECK(lseek(fd, 0, SEEK_SET) == 0, 28);\n"
        "    char p1[3] = {0}, p2[3] = {0};\n"
        "    struct iovec riov[2] = { { p1, 2 }, { p2, 3 } };\n"
        "    CHECK(readv(fd, riov, 2) == 5 && memcmp(p1, \"he\", 2) == 0 && memcmp(p2, \"llo\", 3) == 0, 29);\n"
        "    close(fd);\n"
        "    CHECK(truncate(\"/work/f1\", 10) == 0 && stat(\"f1\", &st) == 0 && st.st_size == 10, 30);\n"
        "\n"
        "    // chmod including 0600 -> 0000 -> 0644 recovery + utimensat.\n"
        "    int held = open(\"f1\", O_RDONLY); CHECK(held >= 0, 101);\n"
        "    CHECK(chmod(\"f1\", 0600) == 0 && stat(\"f1\", &st) == 0 && (st.st_mode & 0777) == 0600, 104);\n"
        "    CHECK(fstat(held, &st) == 0 && (st.st_mode & 0777) == 0600, 105);\n"
        "    CHECK(chmod(\"f1\", 0000) == 0 && stat(\"f1\", &st) == 0 && (st.st_mode & 0777) == 0000, 31);\n"
        "    CHECK(fstat(held, &st) == 0 && (st.st_mode & 0777) == 0000, 102);\n"
        "    CHECK(chmod(\"f1\", 0644) == 0 && stat(\"f1\", &st) == 0 && (st.st_mode & 0777) == 0644, 32);\n"
        "    CHECK(fstat(held, &st) == 0 && (st.st_mode & 0777) == 0644 && close(held) == 0, 103);\n"
        "    held = open(\"f1\", O_RDONLY); CHECK(held >= 0, 106);\n"
        "    CHECK(fstat(held, &st) == 0 && (st.st_mode & 0777) == 0644 && close(held) == 0, 107);\n"
        "    struct timespec ts[2] = { { 1700000000, 0 }, { 1700000000, 0 } };\n"
        "    CHECK(utimensat(AT_FDCWD, \"f1\", ts, 0) == 0 && stat(\"f1\", &st) == 0 && st.st_mtim.tv_sec == 1700000000, 33);\n"
        "    CHECK(access(\"f1\", W_OK) == 0, 34);\n"
        "    CHECK(access(\"f1\", X_OK) == -1 && errno == EACCES, 35);\n"
        "    struct statfs sfs;\n"
        "    CHECK(statfs(\"/work\", &sfs) == 0 && (sfs.f_flags & 1) == 0 && (sfs.f_flags & 8) != 0, 36);\n"
        "\n"
        "    // Hardlinks, symlinks, dangling create, symlink escape confinement.\n"
        "    CHECK(link(\"f1\", \"f1_hard\") == 0 && stat(\"f1\", &st) == 0 && st.st_nlink == 2, 37);\n"
        "    CHECK(unlink(\"f1_hard\") == 0 && stat(\"f1\", &st) == 0 && st.st_nlink == 1, 38);\n"
        "    CHECK(symlink(\"f1\", \"f1_sym\") == 0, 39);\n"
        "    ssize_t rl = readlink(\"f1_sym\", buf, sizeof(buf));\n"
        "    CHECK(rl == 2 && memcmp(buf, \"f1\", 2) == 0, 40);\n"
        "    CHECK(lstat(\"f1_sym\", &st) == 0 && S_ISLNK(st.st_mode), 41);\n"
        "    CHECK(symlink(\"created_via_link\", \"dang\") == 0, 42);\n"
        "    int dfd = open(\"dang\", O_CREAT | O_WRONLY, 0644);\n"
        "    CHECK(dfd >= 0 && write(dfd, \"ok\", 2) == 2, 43);\n"
        "    close(dfd);\n"
        "    CHECK(stat(\"created_via_link\", &st) == 0 && st.st_size == 2, 44);\n"
        "    CHECK(symlink(\"../../../../../../etc/passwd\", \"escape\") == 0, 45);\n"
        "    // Writable mounts reject an escaping target before looking up the destination.\n"
        "    CHECK(open(\"escape\", O_RDONLY) == -1 && errno == EACCES, 46);\n"
        "    CHECK(open(\"escape\", O_RDWR | O_CREAT, 0644) == -1 && errno == EACCES, 47);\n"
        "\n"
        "    // rename / renameat2 (NOREPLACE & EXCHANGE) + rmdir.\n"
        "    int f2 = open(\"f2\", O_CREAT | O_WRONLY, 0644);\n"
        "    CHECK(f2 >= 0 && write(f2, \"two\", 3) == 3, 48);\n"
        "    close(f2);\n"
        "    CHECK(renameat2(AT_FDCWD, \"f2\", AT_FDCWD, \"f1\", RENAME_NOREPLACE) == -1 && errno == EEXIST, 49);\n"
        "    CHECK(renameat2(AT_FDCWD, \"f2\", AT_FDCWD, \"created_via_link\", RENAME_EXCHANGE) == 0, 50);\n"
        "    CHECK(stat(\"f2\", &st) == 0 && st.st_size == 2, 51);\n"
        "    CHECK(rename(\"f2\", \"sub/moved\") == 0, 52);\n"
        "    CHECK(rmdir(\"sub\") == -1 && errno == ENOTEMPTY, 53);\n"
        "    CHECK(unlink(\"sub/moved\") == 0 && rmdir(\"sub\") == 0, 54);\n"
        "\n"
        "    // RO mount protections and cross-mount EXDEV.\n"
        "    CHECK(open(\"/ro/seed\", O_WRONLY) == -1 && errno == EROFS, 55);\n"
        "    CHECK(access(\"/ro/seed\", W_OK) == -1 && errno == EROFS, 56);\n"
        "    CHECK(unlink(\"/ro/seed\") == -1 && errno == EROFS, 57);\n"
        "    CHECK(mkdir(\"/ro/nope\", 0755) == -1 && errno == EROFS, 58);\n"
        "    CHECK(rename(\"/ro/seed\", \"/work/stolen\") == -1 && errno == EXDEV, 59);\n"
        "    CHECK(rename(\"/work/f1\", \"/ro/overwrite\") == -1 && errno == EXDEV, 60);\n"
        "    CHECK(link(\"/ro/seed\", \"/work/hl\") == -1 && errno == EXDEV, 61);\n"
        "\n"
        "    // Built-in /dev character devices + ioctl ENOTTY.\n"
        "    int dn = open(\"/dev/null\", O_RDWR);\n"
        "    CHECK(dn >= 0 && write(dn, \"discard\", 7) == 7 && read(dn, buf, 4) == 0 && lseek(dn, 0, SEEK_SET) == 0, 62);\n"
        "    CHECK(isatty(dn) == 0 && errno == ENOTTY, 63);\n"
        "    close(dn);\n"
        "    int dz = open(\"/dev/zero\", O_RDONLY);\n"
        "    memset(buf, 0x55, 8);\n"
        "    CHECK(dz >= 0 && read(dz, buf, 8) == 8 && buf[0] == 0 && buf[7] == 0, 64);\n"
        "    close(dz);\n"
        "    int df = open(\"/dev/full\", O_WRONLY);\n"
        "    CHECK(df >= 0 && write(df, \"x\", 1) == -1 && errno == ENOSPC, 65);\n"
        "    close(df);\n"
        "    int du = open(\"/dev/urandom\", O_RDONLY);\n"
        "    CHECK(du >= 0 && read(du, buf, 16) == 16, 66);\n"
        "    close(du);\n"
        "\n"
        "    printf(\"rw workspace passed\\n\");\n"
        "    return 0;\n"
        "}\n"
    )
    subprocess.run([*CC, "-O2", source, "-o", binary], check=True)
    dir_grants = collect_ro_dir_grants(binary)
    if dir_grants is None:
        return
    with TemporaryDirectory(prefix="knix-rw-") as scratch:
        base = Path(scratch)
        ro_dir = base / "ro"
        work_dir = base / "work"
        ro_dir.mkdir()
        work_dir.mkdir()
        (ro_dir / "seed").write_bytes(b"seed-data\n")

        guest = invoke(
            "run", "--mem-limit", "128", "--max-fds", "128",
            *dir_grants, "--ro-dir", "/ro", ro_dir, "--rw", work_dir,
            "--", binary,
        )
        assert guest.returncode == 0 and guest.stdout == b"rw workspace passed\n" and guest.stderr == b"", guest
        assert (work_dir / "f1").stat().st_mode & 0o777 == 0o644
        assert (work_dir / "f1").read_bytes() == b"hello\x00\x00\x00\x00\x00"
        assert (work_dir / "created_via_link").read_bytes() == b"two"
        assert os.readlink(work_dir / "f1_sym") == "f1"
        assert not (work_dir / "sub").exists()
        assert (ro_dir / "seed").read_bytes() == b"seed-data\n"

        # CLI validation: duplicate --rw, missing dir, overlap with --ro-dir /work or --ro /work/x.
        dup = invoke("run", "--rw", work_dir, "--rw", work_dir, "--", binary)
        assert dup.returncode == 2, dup
        for bad in (
            ("--rw", base / "missing"),
            ("--ro-dir", "/work", ro_dir, "--rw", work_dir),
            ("--ro", "/work/x", ro_dir / "seed", "--rw", work_dir),
        ):
            rej = invoke("run", *bad, "--", binary)
            assert rej.returncode == 126, (bad, rej)

        # Real host coreutils operating on --ro-dir + --rw /work.
        for tool_name, tool_args in (
            ("mkdir", ("-p", "/work/tree/nested")),
            ("cp", ("/ro/seed", "/work/tree/nested/copied")),
            ("mv", ("/work/tree/nested/copied", "/work/tree/nested/moved")),
        ):
            tool = shutil.which(tool_name)
            if tool is None:
                continue
            t_grants = collect_ro_dir_grants(tool)
            if t_grants is None:
                continue
            with apps.case("coreutils", tool_name):
                res = invoke(
                    "run", "--mem-limit", "128", "--max-fds", "128",
                    *t_grants, "--ro-dir", "/ro", ro_dir, "--rw", work_dir,
                    "--", tool, *tool_args,
                )
                assert res.returncode == 0 and res.stderr == b"", (tool_name, res)
        if shutil.which("mkdir") and shutil.which("cp") and shutil.which("mv"):
            assert (work_dir / "tree" / "nested" / "moved").read_bytes() == b"seed-data\n"
            rm_tool = shutil.which("rm")
            if rm_tool:
                rm_grants = collect_ro_dir_grants(rm_tool)
                if rm_grants is not None:
                    with apps.case("coreutils", "rm"):
                        res = invoke(
                            "run", "--mem-limit", "128", "--max-fds", "128",
                            *rm_grants, "--rw", work_dir, "--", rm_tool, "-rf", "/work/tree",
                        )
                        assert res.returncode == 0 and res.stderr == b"", res
                        assert not (work_dir / "tree").exists()

        # Optional real SQLite workload if sqlite3 binary is present on the host runner.
        sqlite = shutil.which("sqlite3")
        if sqlite is not None:
            sq_grants = collect_ro_dir_grants(sqlite)
            if sq_grants is not None:
                with apps.case("SQLite", "sqlite3"):
                    res = invoke(
                        "run", "--mem-limit", "128", "--max-fds", "128",
                        *sq_grants, "--rw", work_dir, "--", sqlite, "-init", "/dev/null", "/work/test.db",
                        "CREATE TABLE kv(k TEXT PRIMARY KEY, v INT); INSERT INTO kv VALUES('knix', 42); SELECT k, v FROM kv;",
                    )
                    assert res.returncode == 0 and res.stdout == b"knix|42\n", res
                    assert (work_dir / "test.db").stat().st_size > 0


def check_pipes_and_readiness():
    source = FIXTURES / "pipes_readiness.c"
    binary = FIXTURES / "pipes_readiness"
    source.write_text(
        "#define _GNU_SOURCE\n"
        "#include <errno.h>\n"
        "#include <fcntl.h>\n"
        "#include <poll.h>\n"
        "#include <pthread.h>\n"
        "#include <signal.h>\n"
        "#include <stdint.h>\n"
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n"
        "#include <string.h>\n"
        "#include <sys/epoll.h>\n"
        "#include <sys/ioctl.h>\n"
        "#include <sys/select.h>\n"
        "#include <sys/uio.h>\n"
        "#include <time.h>\n"
        "#include <unistd.h>\n"
        "#define CHECK(cond, code) do { if (!(cond)) { fprintf(stderr, \"fail %d errno=%d\\n\", (code), errno); return (code); } } while (0)\n"
        "struct PipeArg { int rfd; int wfd; size_t total; };\n"
        "static void *writer_thread(void *arg) {\n"
        "    struct PipeArg *p = (struct PipeArg *)arg;\n"
        "    struct timespec ts = { 0, 20000000 };\n"
        "    nanosleep(&ts, NULL);\n"
        "    char *blk = (char *)malloc(p->total);\n"
        "    if (!blk) return (void *)1;\n"
        "    memset(blk, 'Z', p->total);\n"
        "    struct iovec iov[2] = { { blk, p->total / 2 }, { blk + p->total / 2, p->total - p->total / 2 } };\n"
        "    ssize_t n = writev(p->wfd, iov, 2);\n"
        "    free(blk);\n"
        "    return (n == (ssize_t)p->total) ? NULL : (void *)2;\n"
        "}\n"
        "static void *delayed_byte(void *arg) {\n"
        "    int wfd = *(int *)arg;\n"
        "    struct timespec ts = { 0, 20000000 };\n"
        "    nanosleep(&ts, NULL);\n"
        "    ssize_t n = write(wfd, \"Q\", 1);\n"
        "    return (n == 1) ? NULL : (void *)1;\n"
        "}\n"
        "int main(void) {\n"
        "    // 1. --stdin verification.\n"
        "    char s1[4] = {0}, s2[8] = {0};\n"
        "    struct iovec siov[2] = { { s1, 3 }, { s2, 6 } };\n"
        "    CHECK(readv(0, siov, 2) == 9 && memcmp(s1, \"std\", 3) == 0 && memcmp(s2, \"in-ok!\", 6) == 0, 1);\n"
        "    CHECK(read(0, s1, 1) == 0, 2);\n"
        "    CHECK(lseek(0, 0, SEEK_SET) == -1 && errno == ESPIPE, 3);\n"
        "    CHECK(write(0, \"x\", 1) == -1 && errno == EBADF, 4);\n"
        "\n"
        "    // 2. Non-blocking pipe2 + F_GETPIPE_SZ + FIONBIO + SIGPIPE(SIG_IGN).\n"
        "    int p[2];\n"
        "    CHECK(pipe2(p, O_NONBLOCK | O_CLOEXEC) == 0, 5);\n"
        "    CHECK(fcntl(p[1], F_GETPIPE_SZ) == 65536, 6);\n"
        "    char tmp[8];\n"
        "    CHECK(read(p[0], tmp, 1) == -1 && errno == EAGAIN, 7);\n"
        "    int nb = 0;\n"
        "    CHECK(ioctl(p[0], FIONBIO, &nb) == 0 && (fcntl(p[0], F_GETFL) & O_NONBLOCK) == 0, 8);\n"
        "    nb = 1;\n"
        "    CHECK(ioctl(p[0], FIONBIO, &nb) == 0 && (fcntl(p[0], F_GETFL) & O_NONBLOCK) != 0, 9);\n"
        "    CHECK(write(p[1], \"abc\", 3) == 3, 10);\n"
        "    CHECK(read(p[0], tmp, 3) == 3 && memcmp(tmp, \"abc\", 3) == 0, 11);\n"
        "    signal(SIGPIPE, SIG_IGN);\n"
        "    close(p[0]);\n"
        "    CHECK(write(p[1], \"x\", 1) == -1 && errno == EPIPE, 12);\n"
        "    close(p[1]);\n"
        "\n"
        "    // 3. Multi-threaded blocking >64 KiB writev + blocking read.\n"
        "    int bp[2];\n"
        "    CHECK(pipe2(bp, O_CLOEXEC) == 0, 13);\n"
        "    struct PipeArg warg = { bp[0], bp[1], 81920 };\n"
        "    pthread_t th;\n"
        "    CHECK(pthread_create(&th, NULL, writer_thread, &warg) == 0, 14);\n"
        "    size_t got = 0;\n"
        "    char rbuf[4096];\n"
        "    while (got < warg.total) {\n"
        "        ssize_t n = read(bp[0], rbuf, sizeof(rbuf));\n"
        "        CHECK(n > 0, 15);\n"
        "        CHECK(rbuf[0] == 'Z' && rbuf[n - 1] == 'Z', 16);\n"
        "        got += (size_t)n;\n"
        "    }\n"
        "    void *tret = (void *)1;\n"
        "    CHECK(pthread_join(th, &tret) == 0 && tret == NULL, 17);\n"
        "\n"
        "    // 4. poll / ppoll / select / pselect6 (timeouts + cross-thread wakeup + POLLHUP/POLLNVAL).\n"
        "    struct pollfd pfds[2] = { { bp[0], POLLIN, 0 }, { 99, POLLIN, 0 } };\n"
        "    CHECK(poll(pfds, 2, 0) == 1 && pfds[0].revents == 0 && pfds[1].revents == POLLNVAL, 18);\n"
        "    struct pollfd pwait = { bp[0], POLLIN, 0 };\n"
        "    CHECK(poll(&pwait, 1, 15) == 0 && pwait.revents == 0, 19);\n"
        "    CHECK(pthread_create(&th, NULL, delayed_byte, &bp[1]) == 0, 20);\n"
        "    CHECK(poll(&pwait, 1, 2000) == 1 && (pwait.revents & POLLIN) != 0, 21);\n"
        "    CHECK(pthread_join(th, &tret) == 0 && tret == NULL, 22);\n"
        "    fd_set rfds;\n"
        "    FD_ZERO(&rfds);\n"
        "    FD_SET(bp[0], &rfds);\n"
        "    struct timeval tv = { 0, 0 };\n"
        "    CHECK(select(bp[0] + 1, &rfds, NULL, NULL, &tv) == 1 && FD_ISSET(bp[0], &rfds), 23);\n"
        "    struct timespec pts = { 0, 5000000 };\n"
        "    CHECK(pselect(0, NULL, NULL, NULL, &pts, NULL) == 0, 24);\n"
        "    CHECK(ppoll(&pwait, 1, &pts, NULL) == 1 && (pwait.revents & POLLIN) != 0, 25);\n"
        "    CHECK(read(bp[0], tmp, 1) == 1 && tmp[0] == 'Q', 26);\n"
        "\n"
        "    // 5. epoll_create1 / epoll_ctl / epoll_pwait (level, EPOLLET, EPOLLONESHOT, nested, 64-bit data ABI).\n"
        "    int ep = epoll_create1(EPOLL_CLOEXEC);\n"
        "    CHECK(ep >= 0, 27);\n"
        "    int reg = open(\"/ro/seed\", O_RDONLY);\n"
        "    struct epoll_event ev = { .events = EPOLLIN, .data.u64 = 0x1122334455667788ULL };\n"
        "    CHECK(reg >= 0 && epoll_ctl(ep, EPOLL_CTL_ADD, reg, &ev) == -1 && errno == EPERM, 28);\n"
        "    close(reg);\n"
        "    ev.events = EPOLLIN | EPOLLET;\n"
        "    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, bp[0], &ev) == 0, 29);\n"
        "    struct epoll_event out[2];\n"
        "    CHECK(epoll_pwait(ep, out, 2, 0, NULL) == 0, 30);\n"
        "    CHECK(write(bp[1], \"1\", 1) == 1, 31);\n"
        "    CHECK(epoll_pwait(ep, out, 2, 0, NULL) == 1 && (out[0].events & EPOLLIN) != 0 && out[0].data.u64 == 0x1122334455667788ULL, 32);\n"
        "    // EPOLLET does not re-fire without new write.\n"
        "    CHECK(epoll_pwait(ep, out, 2, 0, NULL) == 0, 33);\n"
        "    CHECK(write(bp[1], \"2\", 1) == 1, 34);\n"
        "    CHECK(epoll_pwait(ep, out, 2, 0, NULL) == 1 && out[0].data.u64 == 0x1122334455667788ULL, 35);\n"
        "    // EPOLLONESHOT fires once until EPOLL_CTL_MOD re-arms.\n"
        "    ev.events = EPOLLIN | EPOLLONESHOT;\n"
        "    ev.data.u64 = 0xabcdef0123456789ULL;\n"
        "    CHECK(epoll_ctl(ep, EPOLL_CTL_MOD, bp[0], &ev) == 0, 36);\n"
        "    CHECK(epoll_pwait(ep, out, 2, 0, NULL) == 1 && out[0].data.u64 == 0xabcdef0123456789ULL, 37);\n"
        "    CHECK(epoll_pwait(ep, out, 2, 0, NULL) == 0, 38);\n"
        "    // Nested epoll.\n"
        "    int outer = epoll_create1(EPOLL_CLOEXEC);\n"
        "    struct epoll_event oev = { .events = EPOLLIN, .data.u64 = 0x55aa55aaULL };\n"
        "    CHECK(outer >= 0 && epoll_ctl(outer, EPOLL_CTL_ADD, ep, &oev) == 0, 39);\n"
        "    CHECK(epoll_pwait(outer, out, 2, 0, NULL) == 0, 40);\n"
        "    ev.events = EPOLLIN;\n"
        "    CHECK(epoll_ctl(ep, EPOLL_CTL_MOD, bp[0], &ev) == 0, 41);\n"
        "    CHECK(epoll_pwait(outer, out, 2, 0, NULL) == 1 && out[0].data.u64 == 0x55aa55aaULL, 42);\n"
        "    close(bp[1]);\n"
        "    CHECK(read(bp[0], tmp, 2) == 2 && tmp[0] == '1' && tmp[1] == '2', 43);\n"
        "    pwait.fd = bp[0]; pwait.events = POLLIN; pwait.revents = 0;\n"
        "    CHECK(poll(&pwait, 1, 0) == 1 && (pwait.revents & POLLHUP) != 0, 44);\n"
        "    close(outer); close(ep); close(bp[0]);\n"
        "\n"
        "    printf(\"pipes and readiness passed\\n\");\n"
        "    return 0;\n"
        "}\n"
    )
    subprocess.run([*CC, "-O2", "-pthread", source, "-o", binary], check=True)
    dir_grants = collect_ro_dir_grants(binary)
    if dir_grants is None:
        return
    with TemporaryDirectory(prefix="knix-pipes-") as scratch:
        base = Path(scratch)
        stdin_file = base / "stdin.txt"
        stdin_file.write_bytes(b"stdin-ok!")
        ro_dir = base / "ro"
        ro_dir.mkdir()
        (ro_dir / "seed").write_bytes(b"x")

        guest = invoke(
            "run", "--mem-limit", "128", "--max-fds", "128",
            "--stdin", stdin_file, *dir_grants, "--ro-dir", "/ro", ro_dir,
            "--", binary,
        )
        assert guest.returncode == 0 and guest.stdout == b"pipes and readiness passed\n" and guest.stderr == b"", guest

        # CLI validation for --stdin.
        dup = invoke("run", "--stdin", stdin_file, "--stdin", stdin_file, "--", binary)
        assert dup.returncode == 2, dup
        missing = invoke("run", "--stdin", base / "nope", "--", binary)
        assert missing.returncode == 126, missing

        # Real host /usr/bin/cat reading from --stdin!
        cat_tool = shutil.which("cat")
        if cat_tool is not None:
            cat_grants = collect_ro_dir_grants(cat_tool)
            if cat_grants is not None:
                res = invoke("run", "--mem-limit", "128", "--max-fds", "128",
                             "--stdin", stdin_file, *cat_grants, "--", cat_tool)
                assert res.returncode == 0 and res.stdout == b"stdin-ok!" and res.stderr == b"", res

    # On x86-64 with static musl, also run Knix's original stdin, pipes, and multi-threaded pipe fixtures!
    if platform.machine() != "aarch64":
        compiler = os.environ.get("KNIX_MUSL_CC") or shutil.which("musl-gcc")
        if compiler:
            with TemporaryDirectory(prefix="knix-musl-pipes-") as scratch:
                base = Path(scratch)
                empty_in = base / "empty"
                empty_in.write_bytes(b"")
                data_in = base / "data"
                data_in.write_bytes(b"abcde")

                stdin_bin = FIXTURES / "musl-stdin"
                compile_libc_fixture("stdin.k", stdin_bin, shlex.split(compiler), (), "static")
                # Both implicit and explicitly empty Linux stdin are open EOF
                # streams. The no-argument fixture checks Windows' closed fd 0.
                for grants, mode in (((), ("default",)), (("--stdin", empty_in), ("empty",)),
                                     (("--stdin", data_in, "--ro", "/input", data_in), ("a", "b"))):
                    res = invoke("run", *grants, "--", stdin_bin, *mode)
                    assert res.returncode == 42, res

                pipes_bin = FIXTURES / "musl-pipes"
                compile_libc_fixture("pipes.k", pipes_bin, shlex.split(compiler), (), "static")
                res = invoke("run", "--", pipes_bin, "reserved-stdin")
                assert res.returncode == 42, res
                res = invoke("run", "--", pipes_bin, "a", "b")
                assert res.returncode == 128 + signal.SIGPIPE, res

                pt_bin = FIXTURES / "musl-pipe-threads"
                compile_libc_fixture("pipe_threads.k", pt_bin, shlex.split(compiler), (), "static")
                for mode in ("reuse", "eof", "vector", "broken", "interrupt", "restart"):
                    res = invoke("run", "--", pt_bin, mode)
                    assert res.returncode == 42, (mode, res)


def check_python_and_runtime():
    # 1. Verify uname, getppid/getpgid/getsid, gettimeofday, getrusage, sysinfo, prctl,
    #    /proc/self/{exe,fd}, eventfd2, and timerfd_* on both x86-64 and AArch64.
    source = FIXTURES / "runtime_ext.c"
    binary = FIXTURES / "runtime_ext"
    source.write_text(
        "#define _GNU_SOURCE\n"
        "#include <dirent.h>\n"
        "#include <errno.h>\n"
        "#include <poll.h>\n"
        "#include <pthread.h>\n"
        "#include <stdint.h>\n"
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n"
        "#include <string.h>\n"
        "#include <sys/epoll.h>\n"
        "#include <sys/eventfd.h>\n"
        "#include <sys/prctl.h>\n"
        "#include <sys/resource.h>\n"
        "#include <sys/sysinfo.h>\n"
        "#include <sys/time.h>\n"
        "#include <sys/timerfd.h>\n"
        "#include <sys/utsname.h>\n"
        "#include <time.h>\n"
        "#include <unistd.h>\n"
        "#define CHECK(cond, code) do { if (!(cond)) { fprintf(stderr, \"fail %d errno=%d\\n\", (code), errno); return (code); } } while (0)\n"
        "static void *signal_efd(void *arg) {\n"
        "    int efd = *(int *)arg;\n"
        "    struct timespec ts = { 0, 15000000 };\n"
        "    nanosleep(&ts, NULL);\n"
        "    uint64_t inc = 5;\n"
        "    return (write(efd, &inc, 8) == 8) ? NULL : (void *)1;\n"
        "}\n"
        "int main(int argc, char **argv) {\n"
        "    (void)argc;\n"
        "    struct utsname uts;\n"
        "    CHECK(uname(&uts) == 0 && strcmp(uts.sysname, \"Linux\") == 0 && strcmp(uts.nodename, \"knix\") == 0, 1);\n"
        "    CHECK(getppid() == 0 && getpgid(0) == 1 && getsid(0) == 1, 2);\n"
        "    struct timeval tv;\n"
        "    CHECK(gettimeofday(&tv, NULL) == 0 && tv.tv_sec > 1700000000, 3);\n"
        "    struct rusage ru;\n"
        "    CHECK(getrusage(RUSAGE_SELF, &ru) == 0, 4);\n"
        "    struct sysinfo si;\n"
        "    CHECK(sysinfo(&si) == 0 && si.totalram > 0 && si.procs >= 1, 5);\n"
        "    char comm[16] = {0};\n"
        "    CHECK(prctl(PR_SET_NAME, \"knix-test\", 0, 0, 0) == 0, 6);\n"
        "    CHECK(prctl(PR_GET_NAME, comm, 0, 0, 0) == 0 && strcmp(comm, \"knix-test\") == 0, 7);\n"
        "    CHECK(prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1, 8);\n"
        "\n"
        "    // /proc/self/exe and /proc/self/fd.\n"
        "    char exe[512] = {0};\n"
        "    ssize_t elen = readlink(\"/proc/self/exe\", exe, sizeof(exe) - 1);\n"
        "    CHECK(elen > 0 && strcmp(exe, argv[0]) == 0, 9);\n"
        "    DIR *fddir = opendir(\"/proc/self/fd\");\n"
        "    CHECK(fddir != NULL, 10);\n"
        "    int saw_stdout = 0;\n"
        "    struct dirent *de;\n"
        "    while ((de = readdir(fddir)) != NULL) {\n"
        "        if (strcmp(de->d_name, \"1\") == 0) saw_stdout = 1;\n"
        "    }\n"
        "    closedir(fddir);\n"
        "    CHECK(saw_stdout == 1, 11);\n"
        "\n"
        "    // eventfd2 (EFD_SEMAPHORE + blocking cross-thread wakeup + epoll).\n"
        "    int efd = eventfd(2, EFD_SEMAPHORE | EFD_NONBLOCK | EFD_CLOEXEC);\n"
        "    CHECK(efd >= 0, 12);\n"
        "    uint64_t v = 0;\n"
        "    CHECK(read(efd, &v, 8) == 8 && v == 1, 13);\n"
        "    CHECK(read(efd, &v, 8) == 8 && v == 1, 14);\n"
        "    CHECK(read(efd, &v, 8) == -1 && errno == EAGAIN, 15);\n"
        "    close(efd);\n"
        "    int befd = eventfd(0, EFD_CLOEXEC);\n"
        "    CHECK(befd >= 0, 16);\n"
        "    pthread_t th;\n"
        "    CHECK(pthread_create(&th, NULL, signal_efd, &befd) == 0, 17);\n"
        "    CHECK(read(befd, &v, 8) == 8 && v == 5, 18);\n"
        "    void *tret = (void *)1;\n"
        "    CHECK(pthread_join(th, &tret) == 0 && tret == NULL, 19);\n"
        "    close(befd);\n"
        "\n"
        "    // timerfd_create / settime / gettime + poll wakeup.\n"
        "    int tfd = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC);\n"
        "    CHECK(tfd >= 0, 20);\n"
        "    struct itimerspec its = { .it_interval = { 0, 0 }, .it_value = { 0, 15000000 } };\n"
        "    CHECK(timerfd_settime(tfd, 0, &its, NULL) == 0, 21);\n"
        "    struct itimerspec cur;\n"
        "    CHECK(timerfd_gettime(tfd, &cur) == 0, 22);\n"
        "    struct pollfd pfd = { tfd, POLLIN, 0 };\n"
        "    CHECK(poll(&pfd, 1, 1000) == 1 && (pfd.revents & POLLIN) != 0, 23);\n"
        "    CHECK(read(tfd, &v, 8) == 8 && v >= 1, 24);\n"
        "    close(tfd);\n"
        "\n"
        "    printf(\"runtime extensions passed\\n\");\n"
        "    return 0;\n"
        "}\n"
    )
    subprocess.run([*CC, "-O2", "-pthread", source, "-o", binary], check=True)
    dir_grants = collect_ro_dir_grants(binary)
    if dir_grants is None:
        return
    guest = invoke("run", "--mem-limit", "128", "--max-fds", "128", *dir_grants, "--", binary)
    assert guest.returncode == 0 and guest.stdout == b"runtime extensions passed\n" and guest.stderr == b"", guest

    # 2. Run REAL unmodified /usr/bin/python3 inside Knix (json, hashlib, sqlite3 C ext,
    #    threading, os.pipe, selectors.EpollSelector, --ro-dir read & --rw /work write)!
    py_which = shutil.which("python3")
    if py_which is None:
        return
    py_exe = os.path.realpath(py_which)
    if not py_exe.startswith("/usr/"):
        return
    mounts = ["--ro-dir", "/usr", "/usr"]
    for d in ("/lib", "/lib64"):
        if os.path.isdir(d):
            mounts.extend(("--ro-dir", d, d))
    with apps.case("Python", "runtime"), TemporaryDirectory(prefix="knix-python-") as scratch:
        base = Path(scratch)
        ro_dir = base / "ro"
        work_dir = base / "work"
        ro_dir.mkdir()
        work_dir.mkdir()
        (ro_dir / "input.txt").write_bytes(b"hello-from-ro")
        py_code = (
            "import errno, hashlib, json, os, pathlib, platform, selectors, sqlite3, threading\n"
            "assert platform.system() == 'Linux' and platform.node() == 'knix'\n"
            "ro_text = pathlib.Path('/ro/input.txt').read_text()\n"
            "assert ro_text == 'hello-from-ro'\n"
            "try:\n"
            "    open('/ro/blocked', 'w').close()\n"
            "    raise AssertionError('RO write should fail')\n"
            "except OSError as e:\n"
            "    assert e.errno == errno.EROFS\n"
            "digest = hashlib.sha256(ro_text.encode()).hexdigest()[:16]\n"
            "db = sqlite3.connect('/work/py.db')\n"
            "db.execute('CREATE TABLE items(name TEXT, digest TEXT)')\n"
            "db.execute('INSERT INTO items VALUES (?, ?)', ('knix-py', digest))\n"
            "db.commit()\n"
            "row = db.execute('SELECT name, digest FROM items').fetchone()\n"
            "db.close()\n"
            "rfd, wfd = os.pipe()\n"
            "sel = selectors.EpollSelector()\n"
            "sel.register(rfd, selectors.EVENT_READ, data='pipe')\n"
            "t = threading.Thread(target=lambda: os.write(wfd, b'ok'))\n"
            "t.start()\n"
            "evs = sel.select(timeout=2.0)\n"
            "assert len(evs) == 1 and evs[0][0].data == 'pipe'\n"
            "assert os.read(rfd, 2) == b'ok'\n"
            "t.join(); sel.close(); os.close(rfd); os.close(wfd)\n"
            "out = {'name': row[0], 'digest': row[1], 'node': platform.node()}\n"
            "pathlib.Path('/work/out.json').write_text(json.dumps(out, sort_keys=True))\n"
            "print(json.dumps(out, sort_keys=True))\n"
        )
        res = invoke(
            "run", "--mem-limit", "256", "--max-fds", "128",
            *mounts, "--ro-dir", "/ro", ro_dir, "--rw", work_dir,
            "--", py_exe, "-I", "-B", "-c", py_code,
        )
        assert res.returncode == 0 and res.stderr == b"", res
        import hashlib as _hl, json as _json
        want = _json.dumps(
            {"name": "knix-py", "digest": _hl.sha256(b"hello-from-ro").hexdigest()[:16], "node": "knix"},
            sort_keys=True,
        ).encode()
        assert res.stdout.strip() == want, (res.stdout, want)
        assert (work_dir / "out.json").read_bytes() == want
        assert (work_dir / "py.db").stat().st_size > 0


def check_unix_sockets():
    inherited = build_k_fixture(ROOT / "tests/fixtures/windows_unix_sockets.k",
                                FIXTURES / "unix-inherited", K, CC, KFLAGS, libc="static")
    native = subprocess.run([inherited, "inherited", "credentials"], capture_output=True, timeout=5)
    guest = invoke("run", "--", inherited, "inherited", "credentials")
    assert native.returncode == guest.returncode == 0, (native, guest)

    source = FIXTURES / "unix_sockets.c"
    binary = FIXTURES / "unix-sockets"
    source.write_text(
        "#define _GNU_SOURCE\n"
        "#include <errno.h>\n"
        "#include <fcntl.h>\n"
        "#include <poll.h>\n"
        "#include <pthread.h>\n"
        "#include <stddef.h>\n"
        "#include <stdint.h>\n"
        "#include <stdio.h>\n"
        "#include <string.h>\n"
        "#include <sys/epoll.h>\n"
        "#include <sys/ioctl.h>\n"
        "#include <sys/socket.h>\n"
        "#include <sys/stat.h>\n"
        "#include <sys/statfs.h>\n"
        "#include <sys/uio.h>\n"
        "#include <sys/un.h>\n"
        "#include <unistd.h>\n"
        "#define CHECK(cond, code) do { if (!(cond)) { fprintf(stderr, \"sock fail %d errno=%d\\n\", (code), errno); return (code); } } while (0)\n"
        "static void *abs_client_thread(void *arg) {\n"
        "    (void)arg;\n"
        "    int c = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);\n"
        "    if (c < 0) return (void *)1;\n"
        "    struct sockaddr_un sa;\n"
        "    memset(&sa, 0, sizeof(sa));\n"
        "    sa.sun_family = AF_UNIX;\n"
        "    memcpy(sa.sun_path + 1, \"knix_abs_srv\", 12);\n"
        "    socklen_t len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + 12);\n"
        "    if (connect(c, (struct sockaddr *)&sa, len) != 0) { close(c); return (void *)2; }\n"
        "    if (send(c, \"ping\", 4, 0) != 4) { close(c); return (void *)3; }\n"
        "    char reply[8] = {0};\n"
        "    if (recv(c, reply, 4, MSG_WAITALL) != 4 || memcmp(reply, \"pong\", 4) != 0) { close(c); return (void *)4; }\n"
        "    shutdown(c, SHUT_WR);\n"
        "    close(c);\n"
        "    return NULL;\n"
        "}\n"
        "int main(void) {\n"
        "    // 1. Non-AF_UNIX domains remain denied with EAFNOSUPPORT.\n"
        "    errno = 0;\n"
        "    CHECK(socket(AF_INET, SOCK_STREAM, 0) == -1 && errno == EAFNOSUPPORT, 1);\n"
        "    errno = 0;\n"
        "    CHECK(socket(AF_INET6, SOCK_DGRAM, 0) == -1 && errno == EAFNOSUPPORT, 2);\n"
        "    // 2. socketpair SOCK_STREAM + fstat/fstatfs/ioctl(FIONREAD)/getsockopt/setsockopt/MSG_PEEK/shutdown.\n"
        "    int sv[2] = {-1, -1};\n"
        "    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) == 0, 3);\n"
        "    CHECK((fcntl(sv[0], F_GETFD) & FD_CLOEXEC) != 0 && (fcntl(sv[0], F_GETFL) & O_NONBLOCK) != 0, 4);\n"
        "    struct stat st;\n"
        "    CHECK(fstat(sv[0], &st) == 0 && S_ISSOCK(st.st_mode), 5);\n"
        "    struct statfs sfs;\n"
        "    CHECK(fstatfs(sv[0], &sfs) == 0 && sfs.f_type == 0x534f434b, 6);\n"
        "    int val = 0; socklen_t vlen = sizeof(val);\n"
        "    CHECK(getsockopt(sv[0], SOL_SOCKET, SO_TYPE, &val, &vlen) == 0 && val == SOCK_STREAM, 7);\n"
        "    CHECK(getsockopt(sv[0], SOL_SOCKET, SO_DOMAIN, &val, &vlen) == 0 && val == AF_UNIX, 8);\n"
        "    CHECK(getsockopt(sv[0], SOL_SOCKET, SO_ERROR, &val, &vlen) == 0 && val == 0, 9);\n"
        "    struct ucred cred = {0, 0, 0}; socklen_t clen = sizeof(cred);\n"
        "    CHECK(getsockopt(sv[0], SOL_SOCKET, SO_PEERCRED, &cred, &clen) == 0 && cred.pid == 1, 10);\n"
        "    int one = 1;\n"
        "    CHECK(setsockopt(sv[0], SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) == 0, 11);\n"
        "    CHECK(setsockopt(sv[0], SOL_SOCKET, SO_PASSCRED, &one, sizeof(one)) == 0, 12);\n"
        "    CHECK(write(sv[0], \"hello!\", 6) == 6, 13);\n"
        "    int avail = 0;\n"
        "    CHECK(ioctl(sv[1], FIONREAD, &avail) == 0 && avail == 6, 14);\n"
        "    char buf[16] = {0};\n"
        "    CHECK(recv(sv[1], buf, 6, MSG_PEEK) == 6 && memcmp(buf, \"hello!\", 6) == 0, 15);\n"
        "    CHECK(read(sv[1], buf, 6) == 6 && memcmp(buf, \"hello!\", 6) == 0, 16);\n"
        "    errno = 0;\n"
        "    CHECK(recv(sv[1], buf, 4, 0) == -1 && errno == EAGAIN, 17);\n"
        "    CHECK(shutdown(sv[0], SHUT_WR) == 0, 18);\n"
        "    struct pollfd pfd = { sv[1], POLLIN | POLLRDHUP, 0 };\n"
        "    CHECK(poll(&pfd, 1, 0) == 1 && (pfd.revents & POLLIN) && (pfd.revents & POLLRDHUP), 19);\n"
        "    CHECK(read(sv[1], buf, 4) == 0, 20);\n"
        "    errno = 0;\n"
        "    CHECK(send(sv[0], \"x\", 1, MSG_NOSIGNAL) == -1 && errno == EPIPE, 21);\n"
        "    close(sv[0]); close(sv[1]);\n"
        "    // 3. Abstract namespace server + blocking multi-threaded accept4/connect + epoll.\n"
        "    int srv = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);\n"
        "    CHECK(srv >= 0, 22);\n"
        "    struct sockaddr_un sa; memset(&sa, 0, sizeof(sa));\n"
        "    sa.sun_family = AF_UNIX;\n"
        "    memcpy(sa.sun_path + 1, \"knix_abs_srv\", 12);\n"
        "    socklen_t salen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + 12);\n"
        "    CHECK(bind(srv, (struct sockaddr *)&sa, salen) == 0, 23);\n"
        "    CHECK(listen(srv, 4) == 0, 24);\n"
        "    CHECK(getsockopt(srv, SOL_SOCKET, SO_ACCEPTCONN, &val, &vlen) == 0 && val == 1, 25);\n"
        "    struct sockaddr_un got; socklen_t gotlen = sizeof(got);\n"
        "    CHECK(getsockname(srv, (struct sockaddr *)&got, &gotlen) == 0 && gotlen == salen && got.sun_path[0] == 0 && memcmp(got.sun_path + 1, \"knix_abs_srv\", 12) == 0, 26);\n"
        "    pthread_t th;\n"
        "    CHECK(pthread_create(&th, NULL, abs_client_thread, NULL) == 0, 27);\n"
        "    int ep = epoll_create1(EPOLL_CLOEXEC);\n"
        "    CHECK(ep >= 0, 28);\n"
        "    struct epoll_event ev = { .events = EPOLLIN, .data.fd = srv };\n"
        "    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, srv, &ev) == 0, 29);\n"
        "    struct epoll_event out_ev;\n"
        "    CHECK(epoll_wait(ep, &out_ev, 1, 2000) == 1 && out_ev.data.fd == srv && (out_ev.events & EPOLLIN), 30);\n"
        "    int acc = accept4(srv, NULL, NULL, SOCK_CLOEXEC);\n"
        "    CHECK(acc >= 0, 31);\n"
        "    CHECK(recv(acc, buf, 4, MSG_WAITALL) == 4 && memcmp(buf, \"ping\", 4) == 0, 32);\n"
        "    CHECK(send(acc, \"pong\", 4, 0) == 4, 33);\n"
        "    CHECK(recv(acc, buf, 4, 0) == 0, 34);\n"
        "    void *tret = (void *)1;\n"
        "    CHECK(pthread_join(th, &tret) == 0 && tret == NULL, 35);\n"
        "    close(acc); close(ep); close(srv);\n"
        "    // 4. Pathname socket under /work + stat/access/EADDRINUSE/ENXIO/EROFS/unlink.\n"
        "    int ps = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);\n"
        "    CHECK(ps >= 0, 36);\n"
        "    struct sockaddr_un pa; memset(&pa, 0, sizeof(pa));\n"
        "    pa.sun_family = AF_UNIX;\n"
        "    strcpy(pa.sun_path, \"/ro/forbidden.sock\");\n"
        "    errno = 0;\n"
        "    CHECK(bind(ps, (struct sockaddr *)&pa, sizeof(pa)) == -1 && errno == EROFS, 37);\n"
        "    strcpy(pa.sun_path, \"/work/srv.sock\");\n"
        "    CHECK(bind(ps, (struct sockaddr *)&pa, sizeof(pa)) == 0, 38);\n"
        "    CHECK(stat(\"/work/srv.sock\", &st) == 0 && S_ISSOCK(st.st_mode), 39);\n"
        "    CHECK(access(\"/work/srv.sock\", F_OK | R_OK | W_OK) == 0, 40);\n"
        "    errno = 0;\n"
        "    CHECK(open(\"/work/srv.sock\", O_RDONLY) == -1 && errno == ENXIO, 41);\n"
        "    int ps2 = socket(AF_UNIX, SOCK_STREAM, 0);\n"
        "    errno = 0;\n"
        "    CHECK(bind(ps2, (struct sockaddr *)&pa, sizeof(pa)) == -1 && errno == EADDRINUSE, 42);\n"
        "    CHECK(listen(ps, 2) == 0, 43);\n"
        "    CHECK(connect(ps2, (struct sockaddr *)&pa, sizeof(pa)) == 0, 44);\n"
        "    int pacc = accept(ps, NULL, NULL);\n"
        "    CHECK(pacc >= 0, 45);\n"
        "    CHECK(unlink(\"/work/srv.sock\") == 0, 46);\n"
        "    CHECK(stat(\"/work/srv.sock\", &st) == -1 && errno == ENOENT, 47);\n"
        "    close(pacc); close(ps2); close(ps);\n"
        "    // 5. SOCK_DGRAM unconnected sendto/recvfrom + autobind + MSG_TRUNC|MSG_PEEK.\n"
        "    int d1 = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);\n"
        "    int d2 = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);\n"
        "    CHECK(d1 >= 0 && d2 >= 0, 48);\n"
        "    struct sockaddr_un da; memset(&da, 0, sizeof(da));\n"
        "    da.sun_family = AF_UNIX;\n"
        "    memcpy(da.sun_path + 1, \"knix_dg\", 7);\n"
        "    socklen_t dalen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + 7);\n"
        "    CHECK(bind(d1, (struct sockaddr *)&da, dalen) == 0, 49);\n"
        "    struct sockaddr_un auto_sa = { .sun_family = AF_UNIX };\n"
        "    CHECK(bind(d2, (struct sockaddr *)&auto_sa, sizeof(sa_family_t)) == 0, 50);\n"
        "    CHECK(sendto(d2, \"dgram-msg\", 9, 0, (struct sockaddr *)&da, dalen) == 9, 51);\n"
        "    CHECK(recv(d1, NULL, 0, MSG_PEEK | MSG_TRUNC) == 9, 52);\n"
        "    struct sockaddr_un from; socklen_t flen = sizeof(from);\n"
        "    CHECK(recvfrom(d1, buf, 5, MSG_TRUNC, (struct sockaddr *)&from, &flen) == 9 && memcmp(buf, \"dgram\", 5) == 0 && flen > 2 && from.sun_path[0] == 0, 53);\n"
        "    close(d1); close(d2);\n"
        "    // 6. SOCK_SEQPACKET preserves message boundaries.\n"
        "    int sq[2];\n"
        "    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sq) == 0, 54);\n"
        "    CHECK(send(sq[0], \"abc\", 3, 0) == 3 && send(sq[0], \"defg\", 4, 0) == 4, 55);\n"
        "    CHECK(recv(sq[1], buf, sizeof(buf), 0) == 3 && memcmp(buf, \"abc\", 3) == 0, 56);\n"
        "    CHECK(recv(sq[1], buf, sizeof(buf), 0) == 4 && memcmp(buf, \"defg\", 4) == 0, 57);\n"
        "    close(sq[0]);\n"
        "    CHECK(recv(sq[1], buf, sizeof(buf), 0) == 0, 58);\n"
        "    close(sq[1]);\n"
        "    // 7. SCM_RIGHTS fd passing over SOCK_STREAM (with stream boundary) + MSG_CMSG_CLOEXEC.\n"
        "    int rs[2];\n"
        "    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, rs) == 0, 59);\n"
        "    int pfd_pair[2];\n"
        "    CHECK(pipe2(pfd_pair, O_CLOEXEC) == 0, 60);\n"
        "    CHECK(write(pfd_pair[1], \"secret\", 6) == 6, 61);\n"
        "    CHECK(write(rs[0], \"PRE\", 3) == 3, 62);\n"
        "    char payload[2] = {'O', 'K'};\n"
        "    struct iovec siov = { payload, 2 };\n"
        "    union { char buf[CMSG_SPACE(sizeof(int))]; struct cmsghdr align; } sc;\n"
        "    memset(&sc, 0, sizeof(sc));\n"
        "    struct msghdr smsg = {0};\n"
        "    smsg.msg_iov = &siov; smsg.msg_iovlen = 1;\n"
        "    smsg.msg_control = sc.buf; smsg.msg_controllen = sizeof(sc.buf);\n"
        "    struct cmsghdr *cm = CMSG_FIRSTHDR(&smsg);\n"
        "    cm->cmsg_level = SOL_SOCKET; cm->cmsg_type = SCM_RIGHTS; cm->cmsg_len = CMSG_LEN(sizeof(int));\n"
        "    memcpy(CMSG_DATA(cm), &pfd_pair[0], sizeof(int));\n"
        "    CHECK(sendmsg(rs[0], &smsg, 0) == 2, 63);\n"
        "    CHECK(write(rs[0], \"POST\", 4) == 4, 64);\n"
        "    close(pfd_pair[0]);\n"
        "    // First read stops before SCM_RIGHTS boundary.\n"
        "    CHECK(read(rs[1], buf, 10) == 3 && memcmp(buf, \"PRE\", 3) == 0, 65);\n"
        "    char rpay[8] = {0};\n"
        "    struct iovec riov = { rpay, sizeof(rpay) };\n"
        "    union { char buf[CMSG_SPACE(sizeof(int))]; struct cmsghdr align; } rc;\n"
        "    memset(&rc, 0, sizeof(rc));\n"
        "    struct msghdr rmsg = {0};\n"
        "    rmsg.msg_iov = &riov; rmsg.msg_iovlen = 1;\n"
        "    rmsg.msg_control = rc.buf; rmsg.msg_controllen = sizeof(rc.buf);\n"
        "    CHECK(recvmsg(rs[1], &rmsg, MSG_CMSG_CLOEXEC) == 2 && memcmp(rpay, \"OK\", 2) == 0, 66);\n"
        "    struct cmsghdr *rcm = CMSG_FIRSTHDR(&rmsg);\n"
        "    CHECK(rcm && rcm->cmsg_level == SOL_SOCKET && rcm->cmsg_type == SCM_RIGHTS, 67);\n"
        "    int got_fd = -1;\n"
        "    memcpy(&got_fd, CMSG_DATA(rcm), sizeof(int));\n"
        "    CHECK(got_fd >= 0 && (fcntl(got_fd, F_GETFD) & FD_CLOEXEC) != 0, 68);\n"
        "    CHECK(read(got_fd, buf, 6) == 6 && memcmp(buf, \"secret\", 6) == 0, 69);\n"
        "    CHECK(read(rs[1], buf, 10) == 4 && memcmp(buf, \"POST\", 4) == 0, 70);\n"
        "    close(got_fd); close(pfd_pair[1]); close(rs[0]); close(rs[1]);\n"
        "    printf(\"unix sockets passed\\n\");\n"
        "    return 0;\n"
        "}\n"
    )
    subprocess.run([*CC, "-O2", "-pthread", source, "-o", binary], check=True)
    dir_grants = collect_ro_dir_grants(binary)
    if dir_grants is None:
        return
    with TemporaryDirectory(prefix="knix-unix-sock-") as scratch:
        base = Path(scratch)
        ro_dir = base / "ro"
        work_dir = base / "work"
        ro_dir.mkdir()
        work_dir.mkdir()
        guest = invoke(
            "run", "--mem-limit", "128", "--max-fds", "128",
            *dir_grants, "--ro-dir", "/ro", ro_dir, "--rw", work_dir,
            "--", binary,
        )
        assert guest.returncode == 0 and guest.stdout == b"unix sockets passed\n" and guest.stderr == b"", guest

    # 2. Real unmodified /usr/bin/python3 running asyncio Unix server/client + socket.send_fds (SCM_RIGHTS)!
    py_which = shutil.which("python3")
    if py_which is None:
        return
    py_exe = os.path.realpath(py_which)
    if not py_exe.startswith("/usr/"):
        return
    mounts = ["--ro-dir", "/usr", "/usr"]
    for d in ("/lib", "/lib64"):
        if os.path.isdir(d):
            mounts.extend(("--ro-dir", d, d))
    with apps.case("Python", "asyncio"), TemporaryDirectory(prefix="knix-py-asyncio-") as scratch:
        work_dir = Path(scratch) / "work"
        work_dir.mkdir()
        py_code = (
            "import asyncio, errno, os, socket, stat\n"
            "try:\n"
            "    socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
            "    raise AssertionError('AF_INET must fail')\n"
            "except OSError as e:\n"
            "    assert e.errno == errno.EAFNOSUPPORT\n"
            "async def main():\n"
            "    sock_path = '/work/async.sock'\n"
            "    async def handle(reader, writer):\n"
            "        data = await reader.readline()\n"
            "        writer.write(b'echo:' + data)\n"
            "        await writer.drain()\n"
            "        writer.close()\n"
            "        await writer.wait_closed()\n"
            "    server = await asyncio.start_unix_server(handle, path=sock_path)\n"
            "    assert stat.S_ISSOCK(os.stat(sock_path).st_mode)\n"
            "    async def client(tag):\n"
            "        r, w = await asyncio.open_unix_connection(sock_path)\n"
            "        w.write(tag.encode() + b'\\n')\n"
            "        await w.drain()\n"
            "        resp = await r.readline()\n"
            "        w.close()\n"
            "        await w.wait_closed()\n"
            "        return resp.decode().strip()\n"
            "    await asyncio.sleep(0.01)\n"
            "    replies = await asyncio.gather(client('a'), client('b'), client('c'))\n"
            "    server.close()\n"
            "    await server.wait_closed()\n"
            "    os.unlink(sock_path)\n"
            "    assert not os.path.exists(sock_path)\n"
            "    assert replies == ['echo:a', 'echo:b', 'echo:c'], replies\n"
            "asyncio.run(main())\n"
            "# SCM_RIGHTS via Python socket.send_fds / recv_fds\n"
            "a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)\n"
            "fd = os.open('/work/fd_pass.txt', os.O_CREAT | os.O_RDWR | os.O_TRUNC, 0o644)\n"
            "os.write(fd, b'passed-fd-ok')\n"
            "os.lseek(fd, 0, os.SEEK_SET)\n"
            "socket.send_fds(a, [b'F'], [fd])\n"
            "os.close(fd)\n"
            "msg, fds, flags, addr = socket.recv_fds(b, 4, 2)\n"
            "assert msg == b'F' and len(fds) == 1\n"
            "assert os.read(fds[0], 32) == b'passed-fd-ok'\n"
            "os.close(fds[0]); a.close(); b.close()\n"
            "print('python asyncio and unix sockets passed')\n"
        )
        res = invoke(
            "run", "--mem-limit", "256", "--max-fds", "128",
            *mounts, "--rw", work_dir,
            "--", py_exe, "-I", "-B", "-c", py_code,
        )
        assert res.returncode == 0 and res.stdout == b"python asyncio and unix sockets passed\n" and res.stderr == b"", res
        assert (work_dir / "fd_pass.txt").read_bytes() == b"passed-fd-ok"


def check_script_reexec():
    # The script's interpreter becomes the new /proc/self/exe. Exercise both
    # execveat with AT_SYMLINK_NOFOLLOW and the subsequent ordinary execve.
    source = FIXTURES / "script_reexec.c"
    binary = FIXTURES / "script_reexec"
    script = FIXTURES / "script.sh"
    script.write_text("#!/tools/interpreter marker\n")
    source.write_text(r"""
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char **argv) {
    char *env[] = {NULL};
    if (argc == 1) {
        pid_t child = fork();
        if (child < 0) return 70;
        if (!child) {
            char *args[] = {"/tools/script", "tail", NULL};
            execve(args[0], args, env);
            _exit(71);
        }
        int status = 0;
        if (waitpid(child, &status, 0) != child || !WIFEXITED(status)) return 72;
        return WEXITSTATUS(status);
    }
    if (argc == 4) {
        if (strcmp(argv[0], "/tools/interpreter") || strcmp(argv[1], "marker") ||
            strcmp(argv[2], "/tools/script") || strcmp(argv[3], "tail")) return 73;
        char path[128] = {0};
        ssize_t size = readlink("/proc/self/exe", path, sizeof(path));
        if (size <= 0 || size >= (ssize_t)sizeof(path) || strcmp(path, argv[0])) return 77;
        char *next[] = {"/proc/self/exe", argv[0], NULL};
        if (syscall(SYS_execveat, AT_FDCWD, next[0], next, env, AT_SYMLINK_NOFOLLOW) != -1 ||
            errno != ELOOP) return 74;
        execve(next[0], next, env);
        return 75;
    }
    char target[128] = {0};
    ssize_t n = readlink("/proc/self/exe", target, sizeof(target));
    return argc == 2 && n > 0 && n < (ssize_t)sizeof(target) && !strcmp(argv[1], target) ? 42 : 76;
}
""")
    subprocess.run([*CC, "-O2", source, "-o", binary], check=True)
    mounts = collect_ro_dir_grants(binary)
    if mounts is None:
        return
    result = invoke("run", *mounts, "--ro", "/tools/interpreter", binary,
                    "--ro", "/tools/script", script, "--", binary)
    assert result.returncode == 42 and not result.stdout and not result.stderr, result


def check_multiprocess():
    source = FIXTURES / "multiprocess.c"
    binary = FIXTURES / "multiprocess"
    source.write_text(
        "#define _GNU_SOURCE\n"
        "#include <errno.h>\n"
        "#include <fcntl.h>\n"
        "#include <signal.h>\n"
        "#include <stdint.h>\n"
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n"
        "#include <string.h>\n"
        "#include <sys/socket.h>\n"
        "#include <sys/stat.h>\n"
        "#include <sys/syscall.h>\n"
        "#include <sys/wait.h>\n"
        "#include <unistd.h>\n"
        "#define CHECK(cond, code) do { if (!(cond)) { fprintf(stderr, \"mp fail %d errno=%d\\n\", (code), errno); return (code); } } while (0)\n"
        "int main(void) {\n"
        "    CHECK(getpid() == 1 && getppid() == 0, 1);\n"
        "    // 1. fork + pipe IPC + wait4 exit status.\n"
        "    int pfd[2];\n"
        "    CHECK(pipe2(pfd, O_CLOEXEC) == 0, 2);\n"
        "    pid_t c1 = fork();\n"
        "    CHECK(c1 >= 0, 3);\n"
        "    if (c1 == 0) {\n"
        "        close(pfd[0]);\n"
        "        if (getppid() != 1 || getpid() <= 1) _exit(10);\n"
        "        char msg[32];\n"
        "        int n = snprintf(msg, sizeof(msg), \"child:%d\", (int)getpid());\n"
        "        if (write(pfd[1], msg, (size_t)n) != n) _exit(11);\n"
        "        close(pfd[1]);\n"
        "        _exit(37);\n"
        "    }\n"
        "    close(pfd[1]);\n"
        "    char buf[64] = {0};\n"
        "    ssize_t got = read(pfd[0], buf, sizeof(buf) - 1);\n"
        "    close(pfd[0]);\n"
        "    char want[32];\n"
        "    snprintf(want, sizeof(want), \"child:%d\", (int)c1);\n"
        "    CHECK(got == (ssize_t)strlen(want) && strcmp(buf, want) == 0, 4);\n"
        "    int st = 0;\n"
        "    CHECK(waitpid(c1, &st, 0) == c1 && WIFEXITED(st) && WEXITSTATUS(st) == 37, 5);\n"
        "    CHECK(waitpid(-1, &st, 0) == -1 && errno == ECHILD, 6);\n"
        "    // 2. Cross-process AF_UNIX socketpair + kill(SIGTERM) + waitid.\n"
        "    int sv[2];\n"
        "    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0, 7);\n"
        "    pid_t c2 = fork();\n"
        "    CHECK(c2 >= 0, 8);\n"
        "    if (c2 == 0) {\n"
        "        close(sv[0]);\n"
        "        if (setpgid(0, 0) != 0 || getpgid(0) != getpid()) _exit(20);\n"
        "        if (send(sv[1], \"hi\", 2, 0) != 2) _exit(21);\n"
        "        // Wait to be terminated by parent SIGTERM.\n"
        "        char b; (void)read(sv[1], &b, 1);\n"
        "        _exit(22);\n"
        "    }\n"
        "    close(sv[1]);\n"
        "    CHECK(recv(sv[0], buf, 2, MSG_WAITALL) == 2 && memcmp(buf, \"hi\", 2) == 0, 9);\n"
        "    CHECK(kill(c2, SIGTERM) == 0, 10);\n"
        "    siginfo_t si; memset(&si, 0, sizeof(si));\n"
        "    CHECK(waitid(P_PID, (id_t)c2, &si, WEXITED) == 0 && si.si_pid == c2 && si.si_code == CLD_KILLED && si.si_status == SIGTERM, 11);\n"
        "    close(sv[0]);\n"
        "    // 3. vfork + execve (/usr/bin/echo into pipe) + /work noexec enforcement.\n"
        "    int wfd = open(\"/work/noexec_bin\", O_CREAT | O_RDWR | O_TRUNC, 0755);\n"
        "    CHECK(wfd >= 0 && write(wfd, \"#!/bin/sh\\necho bad\\n\", 19) == 19, 12);\n"
        "    close(wfd);\n"
        "    char *bad_argv[] = { \"/work/noexec_bin\", NULL };\n"
        "    char *empty_env[] = { NULL };\n"
        "    errno = 0;\n"
        "    CHECK(execve(\"/work/noexec_bin\", bad_argv, empty_env) == -1 && errno == EACCES, 13);\n"
        "    int ep[2];\n"
        "    CHECK(pipe2(ep, 0) == 0, 14);\n"
        "    CHECK(syscall(436, (unsigned)ep[0], (unsigned)ep[0], 4U) == 0, 15);\n"
        "    pid_t c3 = vfork();\n"
        "    CHECK(c3 >= 0, 16);\n"
        "    if (c3 == 0) {\n"
        "        dup2(ep[1], 1);\n"
        "        close(ep[1]);\n"
        "        char *argv[] = { \"echo\", \"from-execve\", NULL };\n"
        "        char *envp[] = { \"KNIX_ENV=1\", NULL };\n"
        "        execve(\"/usr/bin/echo\", argv, envp);\n"
        "        _exit(127);\n"
        "    }\n"
        "    close(ep[1]);\n"
        "    memset(buf, 0, sizeof(buf));\n"
        "    got = read(ep[0], buf, sizeof(buf) - 1);\n"
        "    close(ep[0]);\n"
        "    CHECK(got == 12 && strcmp(buf, \"from-execve\\n\") == 0, 17);\n"
        "    CHECK(waitpid(c3, &st, 0) == c3 && WIFEXITED(st) && WEXITSTATUS(st) == 0, 18);\n"
        "    printf(\"multiprocess passed\\n\");\n"
        "    return 0;\n"
        "}\n"
    )
    subprocess.run([*CC, "-O2", "-pthread", source, "-o", binary], check=True)
    mounts = ["--ro-dir", "/usr", "/usr"]
    for d in ("/lib", "/lib64", "/bin"):
        if os.path.isdir(d):
            mounts.extend(("--ro-dir", d, d))
    with TemporaryDirectory(prefix="knix-mp-") as scratch:
        work_dir = Path(scratch) / "work"
        work_dir.mkdir()
        guest = invoke(
            "run", "--mem-limit", "128", "--max-fds", "128", "--max-procs", "8",
            *mounts, "--rw", work_dir,
            "--", binary,
        )
        assert guest.returncode == 0 and guest.stdout == b"multiprocess passed\n" and guest.stderr == b"", guest

    # 2. Real unmodified /bin/sh pipeline + /work file redirection + shebang script!
    sh_which = shutil.which("sh")
    tr_which = shutil.which("tr")
    if sh_which is not None and tr_which is not None:
        sh_exe = os.path.realpath(sh_which)
        if sh_exe.startswith("/usr/"):
            with apps.case("Shell", "pipeline"), TemporaryDirectory(prefix="knix-sh-") as scratch:
                base = Path(scratch)
                ro_dir = base / "ro"
                work_dir = base / "work"
                ro_dir.mkdir()
                work_dir.mkdir()
                script = ro_dir / "greet.sh"
                script.write_text("#!/usr/bin/sh\nprintf 'hello %s\\n' \"$1\" | /usr/bin/tr a-z A-Z > /work/pipe.out\n/usr/bin/cat /work/pipe.out\n")
                os.chmod(script, 0o755)
                res = invoke(
                    "run", "--mem-limit", "128", "--max-fds", "128", "--max-procs", "8",
                    *mounts, "--ro-dir", "/ro", ro_dir, "--rw", work_dir,
                    "--", sh_exe, "-c", "/ro/greet.sh knix",
                )
                assert res.returncode == 0 and res.stdout == b"HELLO KNIX\n" and res.stderr == b"", res
                assert (work_dir / "pipe.out").read_bytes() == b"HELLO KNIX\n"

    # 3. Real unmodified /usr/bin/python3 running subprocess.run with pipes!
    py_which = shutil.which("python3")
    if py_which is not None and tr_which is not None:
        py_exe = os.path.realpath(py_which)
        if py_exe.startswith("/usr/"):
            with apps.case("Python", "subprocess"), TemporaryDirectory(prefix="knix-py-subproc-") as scratch:
                work_dir = Path(scratch) / "work"
                work_dir.mkdir()
                py_code = (
                    "import subprocess\n"
                    "r = subprocess.run(['/usr/bin/tr', 'a-z', 'A-Z'], input=b'knix-subproc\\n', capture_output=True, check=True)\n"
                    "assert r.stdout == b'KNIX-SUBPROC\\n' and r.stderr == b''\n"
                    "print('python subprocess passed')\n"
                )
                res = invoke(
                    "run", "--mem-limit", "256", "--max-fds", "128", "--max-procs", "8",
                    *mounts, "--rw", work_dir,
                    "--", py_exe, "-I", "-B", "-c", py_code,
                )
                assert res.returncode == 0 and res.stdout == b"python subprocess passed\n" and res.stderr == b"", res


def check_git_and_toolchains():
    # 1. Linux POSIX file transfer / flock / chown / O_NOATIME checks
    source = FIXTURES / "file_ops.c"
    binary = FIXTURES / "file-ops"
    source.write_text(
        "#define _GNU_SOURCE\n"
        "#include <errno.h>\n"
        "#include <fcntl.h>\n"
        "#include <stdio.h>\n"
        "#include <string.h>\n"
        "#include <sys/file.h>\n"
        "#include <sys/sendfile.h>\n"
        "#include <sys/stat.h>\n"
        "#include <unistd.h>\n"
        "#define CHECK(cond, code) do { if (!(cond)) { fprintf(stderr, \"fail %d (errno=%d)\\n\", (code), errno); return (code); } } while (0)\n"
        "int main(void) {\n"
        "    int in = open(\"/ro/src.txt\", O_RDONLY | O_NOATIME);\n"
        "    CHECK(in >= 0, 1);\n"
        "    int out = open(\"/work/sf.out\", O_CREAT | O_RDWR | O_TRUNC, 0644);\n"
        "    CHECK(out >= 0, 2);\n"
        "    CHECK(flock(out, LOCK_EX | LOCK_NB) == 0, 3);\n"
        "    CHECK(flock(out, LOCK_UN) == 0, 4);\n"
        "    CHECK(flock(out, 99) == -1 && errno == EINVAL, 5);\n"
        "    CHECK(chown(\"/work/sf.out\", (uid_t)-1, (gid_t)-1) == 0, 6);\n"
        "    CHECK(fchown(out, geteuid(), getegid()) == 0, 7);\n"
        "    CHECK(lchown(\"/work/sf.out\", geteuid() + 1, (gid_t)-1) == -1 && errno == EPERM, 8);\n"
        "    CHECK(chown(\"/ro/src.txt\", (uid_t)-1, (gid_t)-1) == -1 && errno == EROFS, 9);\n"
        "    off_t off = 6;\n"
        "    ssize_t n = sendfile(out, in, &off, 10);\n"
        "    CHECK(n == 10 && off == 16, 10);\n"
        "    char buf[32];\n"
        "    memset(buf, 0, sizeof(buf));\n"
        "    CHECK(pread(out, buf, sizeof(buf), 0) == 10 && memcmp(buf, \"knix-range\", 10) == 0, 11);\n"
        "    int cfr = open(\"/work/cfr.out\", O_CREAT | O_RDWR | O_TRUNC, 0644);\n"
        "    CHECK(cfr >= 0, 12);\n"
        "    loff_t off_in = 0, off_out = 0;\n"
        "    n = copy_file_range(in, &off_in, cfr, &off_out, 16, 0);\n"
        "    CHECK(n == 16 && off_in == 16 && off_out == 16, 13);\n"
        "    memset(buf, 0, sizeof(buf));\n"
        "    CHECK(pread(cfr, buf, sizeof(buf), 0) == 16 && memcmp(buf, \"012345knix-range\", 16) == 0, 14);\n"
        "    close(cfr); close(out); close(in);\n"
        "    printf(\"file ops passed\\n\");\n"
        "    return 0;\n"
        "}\n"
    )
    subprocess.run([*CC, "-O2", source, "-o", binary], check=True)
    mounts = ["--ro-dir", "/usr", "/usr"]
    for d in ("/lib", "/lib64", "/bin"):
        if os.path.isdir(d):
            mounts.extend(("--ro-dir", d, d))
    with TemporaryDirectory(prefix="knix-fops-") as scratch:
        base = Path(scratch)
        ro_dir = base / "ro"
        work_dir = base / "work"
        ro_dir.mkdir()
        work_dir.mkdir()
        (ro_dir / "src.txt").write_bytes(b"012345knix-range-tail")
        res = invoke(
            "run", "--mem-limit", "128", "--max-fds", "64",
            *mounts, "--ro-dir", "/ro", ro_dir, "--rw", work_dir,
            "--", binary,
        )
        assert res.returncode == 0 and res.stdout == b"file ops passed\n" and res.stderr == b"", res
        assert (work_dir / "sf.out").read_bytes() == b"knix-range"
        assert (work_dir / "cfr.out").read_bytes() == b"012345knix-range"

    # 2. Real unmodified /usr/bin/git end-to-end workflow + host git fsck verification!
    sh_which = shutil.which("sh")
    git_which = shutil.which("git")
    if sh_which is not None and git_which is not None:
        sh_exe = os.path.realpath(sh_which)
        git_exe = os.path.realpath(git_which)
        if sh_exe.startswith("/usr/") and git_exe.startswith("/usr/"):
            with apps.case("Git", "fsck"), TemporaryDirectory(prefix="knix-git-") as scratch:
                base = Path(scratch)
                ro_dir = base / "ro"
                work_dir = base / "work"
                ro_dir.mkdir()
                work_dir.mkdir()
                (ro_dir / "seed.txt").write_text("seed\n")
                script = (
                    "set -e\n"
                    "export HOME=/work PATH=/usr/bin:/bin GIT_PAGER=cat GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/work/.gitconfig\n"
                    f"{git_exe} init -q -b main /work/repo\n"
                    "cd /work/repo\n"
                    f"{git_exe} config user.name Knix\n"
                    f"{git_exe} config user.email knix@example.com\n"
                    "printf 'alpha\\n' > hello.txt\n"
                    f"{git_exe} add hello.txt\n"
                    f"{git_exe} commit -q -m first\n"
                    "printf 'beta\\n' >> hello.txt\n"
                    f"{git_exe} add hello.txt\n"
                    f"{git_exe} commit -q -m second\n"
                    f"{git_exe} status --short\n"
                    f"{git_exe} log --format=%s\n"
                    f"{git_exe} diff HEAD~1 -- hello.txt\n"
                )
                res = invoke(
                    "run", "--mem-limit", "256", "--max-fds", "128", "--max-procs", "16",
                    *mounts, "--ro-dir", "/ro", ro_dir, "--rw", work_dir,
                    "--", sh_exe, "-c", script,
                )
                assert res.returncode == 0 and res.stderr == b"", res
                assert res.stdout.startswith(b"second\nfirst\n") and b"+beta\n" in res.stdout, res
                fsck = subprocess.run(
                    [git_exe, "-C", str(work_dir / "repo"), "fsck", "--full", "--strict"],
                    capture_output=True, timeout=10,
                )
                assert fsck.returncode == 0, fsck
                hlog = subprocess.run(
                    [git_exe, "-C", str(work_dir / "repo"), "log", "--format=%s"],
                    capture_output=True, timeout=10,
                )
                assert hlog.returncode == 0 and hlog.stdout == b"second\nfirst\n", hlog

    # 3. Real unmodified /usr/bin/gcc compiling C -> ELF .o inside Knix (vfork+execve cc1/as pipeline)
    cc_which = shutil.which("gcc")
    if sh_which is not None and cc_which is not None:
        sh_exe = os.path.realpath(sh_which)
        cc_exe = os.path.realpath(cc_which)
        if sh_exe.startswith("/usr/") and cc_exe.startswith("/usr/"):
            with apps.case("GCC", "link"), TemporaryDirectory(prefix="knix-cc-") as scratch:
                work_dir = Path(scratch) / "work"
                (work_dir / "tmp").mkdir(parents=True)
                (work_dir / "add.c").write_text("int knix_add(int a, int b) { return a * 6 + b; }\n")
                res = invoke(
                    "run", "--mem-limit", "256", "--max-fds", "128", "--max-procs", "16",
                    *mounts, "--rw", work_dir,
                    "--", sh_exe, "-c",
                    f"export PATH=/usr/bin:/bin TMPDIR=/work/tmp; {cc_exe} -O0 -c /work/add.c -o /work/add.o",
                )
                assert res.returncode == 0 and res.stderr == b"", res
                obj = work_dir / "add.o"
                assert obj.is_file() and obj.read_bytes()[:4] == b"\x7fELF"
                driver_c = Path(scratch) / "driver.c"
                driver_bin = Path(scratch) / "driver"
                driver_c.write_text("extern int knix_add(int, int); int main(void) { return knix_add(6, 6); }\n")
                subprocess.run([*CC, driver_c, obj, "-o", driver_bin], check=True)
                ran = subprocess.run([driver_bin], capture_output=True, timeout=5)
                assert ran.returncode == 42, ran


def check_wave_o12():
    """Verify Wave O12: memfd_create+seals+noexec, pidfd_*+CLONE_PIDFD, signalfd4, and job control."""
    src = r"""
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef F_ADD_SEALS
#define F_ADD_SEALS 1033
#define F_GET_SEALS 1034
#define F_SEAL_SEAL   0x0001
#define F_SEAL_SHRINK 0x0002
#define F_SEAL_GROW   0x0004
#define F_SEAL_WRITE  0x0008
#endif
#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC       0x0001U
#define MFD_ALLOW_SEALING 0x0002U
#endif
#ifndef CLONE_PIDFD
#define CLONE_PIDFD 0x00001000
#endif
#ifndef P_PIDFD
#define P_PIDFD 3
#endif
#ifndef SYS_pidfd_send_signal
#define SYS_pidfd_send_signal 424
#endif
#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif
#ifndef SYS_clone3
#define SYS_clone3 435
#endif
#ifndef SYS_pidfd_getfd
#define SYS_pidfd_getfd 438
#endif

struct my_clone_args {
    uint64_t flags;
    uint64_t pidfd;
    uint64_t child_tid;
    uint64_t parent_tid;
    uint64_t exit_signal;
    uint64_t stack;
    uint64_t stack_size;
    uint64_t tls;
    uint64_t set_tid;
    uint64_t set_tid_size;
    uint64_t cgroup;
};

static volatile sig_atomic_t got_usr1 = 0;
static void on_usr1(int sig) { (void)sig; got_usr1 = 1; }

static void fail(int code) { _exit(code); }

static void test_memfd(off_t limit) {
    int mfd = (int)syscall(SYS_memfd_create, "knix-test", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (mfd < 0) fail(1);
    if ((fcntl(mfd, F_GETFD) & FD_CLOEXEC) == 0) fail(2);
    if (write(mfd, "hello-memfd", 11) != 11) fail(3);
    if (lseek(mfd, 0, SEEK_SET) != 0) fail(4);
    char buf[32] = {0};
    if (read(mfd, buf, 16) != 11 || memcmp(buf, "hello-memfd", 11) != 0) fail(5);
    struct stat st;
    if (fstat(mfd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size != 11) fail(6);
    struct statfs sfs;
    if (fstatfs(mfd, &sfs) != 0 || (unsigned long)sfs.f_type != 0x01021994UL) fail(7);

    void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, mfd, 0);
    if (p == MAP_FAILED || memcmp(p, "hello-memfd", 11) != 0) fail(8);
    munmap(p, 4096);

    errno = 0;
    if (mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE, mfd, 0) != MAP_FAILED || errno != EACCES) fail(9);
    errno = 0;
    if (syscall(SYS_memfd_create, "bad-exec", 0x10U) != -1 || errno != EPERM) fail(10);
    errno = 0;
    if (ftruncate(mfd, limit) != 0) fail(11);
    errno = 0;
    if (ftruncate(mfd, limit + 1) != -1 || errno != EFBIG) fail(11);
    if (ftruncate(mfd, 11) != 0) fail(11);

    int seals = F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL;
    if (fcntl(mfd, F_ADD_SEALS, seals) != 0) fail(12);
    if ((fcntl(mfd, F_GET_SEALS) & seals) != seals) fail(13);
    errno = 0;
    if (write(mfd, "x", 1) != -1 || errno != EPERM) fail(14);
    errno = 0;
    if (ftruncate(mfd, 0) != -1 || errno != EPERM) fail(15);
    errno = 0;
    if (fcntl(mfd, F_ADD_SEALS, F_SEAL_SHRINK) != -1 || errno != EPERM) fail(16);
    close(mfd);

    int mfd2 = (int)syscall(SYS_memfd_create, "", MFD_CLOEXEC);
    if (mfd2 < 0 || write(mfd2, "passed-mfd", 10) != 10) fail(17);
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) fail(18);
    pid_t pid = fork();
    if (pid < 0) fail(19);
    if (pid == 0) {
        close(sv[0]);
        close(mfd2);
        char b = 0;
        struct iovec iov = { .iov_base = &b, .iov_len = 1 };
        char cbuf[CMSG_SPACE(sizeof(int))];
        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf;
        msg.msg_controllen = sizeof(cbuf);
        if (recvmsg(sv[1], &msg, 0) != 1) _exit(20);
        struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
        if (!cm || cm->cmsg_type != SCM_RIGHTS) _exit(21);
        int rfd = -1;
        memcpy(&rfd, CMSG_DATA(cm), sizeof(int));
        char got[16] = {0};
        if (pread(rfd, got, 10, 0) != 10 || memcmp(got, "passed-mfd", 10) != 0) _exit(22);
        _exit(0);
    }
    close(sv[1]);
    char b = 'M';
    struct iovec iov = { .iov_base = &b, .iov_len = 1 };
    char cbuf[CMSG_SPACE(sizeof(int))];
    memset(cbuf, 0, sizeof(cbuf));
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);
    struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cm), &mfd2, sizeof(int));
    if (sendmsg(sv[0], &msg, 0) != 1) fail(23);
    int st_c = 0;
    if (waitpid(pid, &st_c, 0) != pid || !WIFEXITED(st_c) || WEXITSTATUS(st_c) != 0) fail(24);
    close(sv[0]);
    close(mfd2);
}

static void test_pidfd(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_usr1;
    if (sigaction(SIGUSR1, &sa, NULL) != 0) fail(30);

    int sync_p[2];
    if (pipe(sync_p) != 0) fail(31);
    int child_pidfd = -1;
    struct my_clone_args ca;
    memset(&ca, 0, sizeof(ca));
    ca.flags = CLONE_PIDFD;
    ca.pidfd = (uint64_t)(uintptr_t)&child_pidfd;
    ca.exit_signal = SIGCHLD;
    long child = syscall(SYS_clone3, &ca, sizeof(ca));
    if (child < 0) fail(32);
    if (child == 0) {
        close(sync_p[0]);
        int secret[2];
        if (pipe(secret) != 0) _exit(33);
        if (write(secret[1], "from-stolen-pipe", 16) != 16) _exit(34);
        close(secret[1]);
        int rfd = secret[0];
        if (write(sync_p[1], &rfd, sizeof(rfd)) != (ssize_t)sizeof(rfd)) _exit(35);
        close(sync_p[1]);
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 10000000L };
        while (!got_usr1) nanosleep(&ts, NULL);
        _exit(23);
    }
    close(sync_p[1]);
    if (child_pidfd < 0) fail(36);
    if ((fcntl(child_pidfd, F_GETFD) & FD_CLOEXEC) == 0) fail(37);
    struct statfs pfs;
    if (fstatfs(child_pidfd, &pfs) != 0 || (unsigned long)pfs.f_type != 0x50494446UL) fail(38);
    errno = 0;
    if (lseek(child_pidfd, 0, SEEK_CUR) != -1 || errno != ESPIPE) fail(39);

    int target_fd = -1;
    if (read(sync_p[0], &target_fd, sizeof(target_fd)) != (ssize_t)sizeof(target_fd) || target_fd < 0) fail(40);
    close(sync_p[0]);

    int stolen = (int)syscall(SYS_pidfd_getfd, child_pidfd, target_fd, 0);
    if (stolen < 0 || (fcntl(stolen, F_GETFD) & FD_CLOEXEC) == 0) fail(41);
    char sbuf[32] = {0};
    if (read(stolen, sbuf, 16) != 16 || memcmp(sbuf, "from-stolen-pipe", 16) != 0) fail(42);
    close(stolen);

    int ep = epoll_create1(EPOLL_CLOEXEC);
    if (ep < 0) fail(43);
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.u64 = 0x55aaULL;
    if (epoll_ctl(ep, EPOLL_CTL_ADD, child_pidfd, &ev) != 0) fail(44);
    struct epoll_event out;
    if (epoll_wait(ep, &out, 1, 0) != 0) fail(45);

    if (syscall(SYS_pidfd_send_signal, child_pidfd, SIGUSR1, NULL, 0) != 0) fail(46);
    if (epoll_wait(ep, &out, 1, 2000) != 1 || (out.events & EPOLLIN) == 0 || out.data.u64 != 0x55aaULL) fail(47);
    close(ep);

    siginfo_t si;
    memset(&si, 0, sizeof(si));
    if (waitid((idtype_t)P_PIDFD, (id_t)child_pidfd, &si, WEXITED) != 0) fail(48);
    if (si.si_code != CLD_EXITED || si.si_pid != (pid_t)child || si.si_status != 23) fail(49);

    struct pollfd pfd = { .fd = child_pidfd, .events = POLLIN };
    if (poll(&pfd, 1, 0) != 1 || (pfd.revents & (POLLIN | POLLHUP)) != (POLLIN | POLLHUP)) fail(50);
    errno = 0;
    if (syscall(SYS_pidfd_send_signal, child_pidfd, 0, NULL, 0) != -1 || errno != ESRCH) fail(51);
    close(child_pidfd);

    int rdy[2], go[2];
    if (pipe(rdy) != 0 || pipe(go) != 0) fail(52);
    pid_t c2 = fork();
    if (c2 < 0) fail(53);
    if (c2 == 0) {
        close(rdy[0]);
        close(go[1]);
        if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) _exit(54);
        close(rdy[1]);
        char ch = 0;
        if (read(go[0], &ch, 1) < 0) _exit(54);
        _exit(0);
    }
    close(rdy[1]);
    close(go[0]);
    char dummy = 0;
    if (read(rdy[0], &dummy, 1) != 0) fail(55);
    close(rdy[0]);
    int pfd2 = (int)syscall(SYS_pidfd_open, c2, 0);
    if (pfd2 < 0) fail(55);
    errno = 0;
    if (syscall(SYS_pidfd_getfd, pfd2, 0, 0) != -1 || errno != EPERM) fail(56);
    if (write(go[1], "g", 1) != 1) fail(57);
    close(go[1]);
    int st2 = 0;
    if (waitpid(c2, &st2, 0) != c2 || !WIFEXITED(st2) || WEXITSTATUS(st2) != 0) fail(58);
    close(pfd2);
}

static void test_signalfd(void) {
    sigset_t mask, oldmask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGUSR2);
    sigaddset(&mask, SIGCHLD);
    if (sigprocmask(SIG_BLOCK, &mask, &oldmask) != 0) fail(60);

    int sfd = signalfd(-1, &mask, SFD_CLOEXEC | SFD_NONBLOCK);
    if (sfd < 0) fail(61);
    struct signalfd_siginfo info;
    errno = 0;
    if (read(sfd, &info, sizeof(info)) != -1 || errno != EAGAIN) fail(62);

    int ep = epoll_create1(EPOLL_CLOEXEC);
    if (ep < 0) fail(63);
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.u64 = 0x77ccULL;
    if (epoll_ctl(ep, EPOLL_CTL_ADD, sfd, &ev) != 0) fail(64);

    if (kill(getpid(), SIGUSR2) != 0) fail(65);
    struct epoll_event out;
    if (epoll_wait(ep, &out, 1, 1000) != 1 || (out.events & EPOLLIN) == 0) fail(66);
    memset(&info, 0, sizeof(info));
    if (read(sfd, &info, sizeof(info)) != (ssize_t)sizeof(info)) fail(67);
    if (info.ssi_signo != SIGUSR2 || info.ssi_pid != (uint32_t)getpid()) fail(68);

    pid_t child = fork();
    if (child < 0) fail(69);
    if (child == 0) _exit(19);
    if (epoll_wait(ep, &out, 1, 2000) != 1 || (out.events & EPOLLIN) == 0) fail(70);
    memset(&info, 0, sizeof(info));
    if (read(sfd, &info, sizeof(info)) != (ssize_t)sizeof(info)) fail(71);
    if (info.ssi_signo != SIGCHLD || info.ssi_code != CLD_EXITED ||
        info.ssi_pid != (uint32_t)child || info.ssi_status != 19) fail(72);
    int st = 0;
    if (waitpid(child, &st, 0) != child || !WIFEXITED(st) || WEXITSTATUS(st) != 19) fail(73);
    close(ep);
    close(sfd);
    if (sigprocmask(SIG_SETMASK, &oldmask, NULL) != 0) fail(74);
}

static void test_job_control(void) {
    int rdy[2], go[2];
    if (pipe(rdy) != 0 || pipe(go) != 0) fail(80);
    pid_t c1 = fork();
    if (c1 < 0) fail(81);
    if (c1 == 0) {
        close(rdy[0]);
        close(go[1]);
        close(rdy[1]);
        char ch = 0;
        if (read(go[0], &ch, 1) != 1) _exit(82);
        _exit(31);
    }
    close(rdy[1]);
    close(go[0]);
    char dummy = 0;
    if (read(rdy[0], &dummy, 1) != 0) fail(82);
    close(rdy[0]);

    if (kill(c1, SIGSTOP) != 0) fail(83);
    int st = 0;
    if (waitpid(c1, &st, WUNTRACED) != c1 || !WIFSTOPPED(st) || WSTOPSIG(st) != SIGSTOP) fail(84);
    if (waitpid(c1, &st, WUNTRACED | WNOHANG) != 0) fail(85);
    if (kill(c1, SIGCONT) != 0) fail(86);
    if (waitpid(c1, &st, WCONTINUED) != c1 || !WIFCONTINUED(st)) fail(87);
    if (write(go[1], "x", 1) != 1) fail(88);
    close(go[1]);
    if (waitpid(c1, &st, 0) != c1 || !WIFEXITED(st) || WEXITSTATUS(st) != 31) fail(89);

    int rdy2[2];
    if (pipe(rdy2) != 0) fail(90);
    pid_t c2 = fork();
    if (c2 < 0) fail(91);
    if (c2 == 0) {
        close(rdy2[0]);
        close(rdy2[1]);
        struct timespec ts = { .tv_sec = 5, .tv_nsec = 0 };
        nanosleep(&ts, NULL);
        _exit(0);
    }
    close(rdy2[1]);
    if (read(rdy2[0], &dummy, 1) != 0) fail(91);
    close(rdy2[0]);
    if (kill(c2, SIGSTOP) != 0) fail(92);
    if (waitpid(c2, &st, WUNTRACED) != c2 || !WIFSTOPPED(st)) fail(93);
    if (kill(c2, SIGKILL) != 0) fail(94);
    if (waitpid(c2, &st, 0) != c2 || !WIFSIGNALED(st) || WTERMSIG(st) != SIGKILL) fail(95);
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "default-budget")) {
        test_memfd(32L * 1024 * 1024);
        return 0;
    }
    test_memfd(16L * 1024 * 1024);
    test_pidfd();
    test_signalfd();
    test_job_control();
    puts("wave o12 passed");
    return 0;
}
"""
    with TemporaryDirectory(prefix="knix-o12-") as scratch:
        c_path = Path(scratch) / "o12.c"
        bin_path = Path(scratch) / "o12"
        c_path.write_text(src)
        subprocess.run([*CC, "-Wall", "-Wextra", "-Werror", "-O2", c_path, "-o", bin_path], check=True)
        mounts = ["--ro-dir", "/usr", "/usr"]
        for d in ("/lib", "/lib64", "/bin"):
            if os.path.isdir(d):
                mounts.extend(("--ro-dir", d, d))
        default = invoke("run", *mounts, "--", bin_path, "default-budget")
        assert default.returncode == 0 and not default.stdout and not default.stderr, default
        res = invoke("run", "--mem-limit", "128", "--max-fds", "64", "--max-procs", "16",
                     *mounts, "--", bin_path)
        assert res.returncode == 0 and res.stdout == b"wave o12 passed\n" and res.stderr == b"", res


def check_wave_o13():
    """Verify Wave O13: Linux PTY (/dev/ptmx, /dev/pts/N, /dev/tty, termios, winsize, job control) and --tty."""
    src = r"""
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#ifndef TIOCGPTPEER
#define TIOCGPTPEER 0x5441
#endif

static volatile sig_atomic_t got_int = 0;
static volatile sig_atomic_t got_winch = 0;
static volatile sig_atomic_t got_hup = 0;
static void on_int(int s) { (void)s; got_int = 1; }
static void on_winch(int s) { (void)s; got_winch = 1; }
static void on_hup(int s) { (void)s; got_hup = 1; }
static void fail(int c) { _exit(c); }

static void test_pty_basic(void) {
    int master = open("/dev/ptmx", O_RDWR | O_NOCTTY);
    if (master < 0) fail(1);
    if (isatty(master) != 1) fail(2);
    int ptn = -1;
    if (ioctl(master, TIOCGPTN, &ptn) != 0 || ptn != 0) fail(3);
    int lck = -1;
    if (ioctl(master, TIOCGPTLCK, &lck) != 0 || lck != 1) fail(4);

    char spath[32];
    snprintf(spath, sizeof(spath), "/dev/pts/%d", ptn);
    errno = 0;
    if (open(spath, O_RDWR | O_NOCTTY) != -1 || errno != EIO) fail(5);
    lck = 0;
    if (ioctl(master, TIOCSPTLCK, &lck) != 0) fail(6);

    DIR *d = opendir("/dev/pts");
    if (!d) fail(7);
    int saw0 = 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, "0") == 0) saw0 = 1;
    }
    closedir(d);
    if (!saw0) fail(8);

    int slave = open(spath, O_RDWR | O_NOCTTY);
    if (slave < 0 || isatty(slave) != 1) fail(9);
    struct stat by_path, by_fd;
    if (stat(spath, &by_path) || fstat(slave, &by_fd) || !S_ISCHR(by_path.st_mode) ||
        by_path.st_dev != by_fd.st_dev || by_path.st_ino != by_fd.st_ino ||
        by_path.st_rdev != by_fd.st_rdev) fail(101);
    if (stat("/dev/pts", &by_path) || !S_ISDIR(by_path.st_mode)) fail(102);
    if (stat("/dev/pts/0/", &by_path) != -1 || errno != ENOTDIR) fail(103);
    int pts = open("/dev/pts", O_RDONLY | O_DIRECTORY);
    if (pts < 0 || fstatat(pts, "0", &by_path, 0) || by_path.st_ino != by_fd.st_ino) fail(104);
    close(pts);
    close(slave);
    slave = open(spath, O_RDWR | O_NOCTTY);
    if (slave < 0 || fstat(slave, &by_path) || by_path.st_rdev != by_fd.st_rdev) fail(105);
    int other = open("/dev/ptmx", O_RDWR | O_NOCTTY);
    if (other < 0 || ioctl(other, TIOCSPTLCK, &lck)) fail(106);
    int next = open("/dev/pts/1", O_RDWR | O_NOCTTY);
    if (next < 0 || stat("/dev/pts/1", &by_path) || by_path.st_rdev == by_fd.st_rdev) fail(107);
    const char *second = ttyname(next);
    if (!second || strcmp(second, "/dev/pts/1")) fail(108);
    close(next);
    close(other);
    const char *tn = ttyname(slave);
    if (!tn || strcmp(tn, "/dev/pts/0") != 0) fail(10);
    struct statfs sfs;
    if (fstatfs(slave, &sfs) != 0 || (unsigned long)sfs.f_type != 0x1cd1UL) fail(11);
    errno = 0;
    if (lseek(slave, 0, SEEK_CUR) != -1 || errno != ESPIPE) fail(12);

    int peer = ioctl(master, TIOCGPTPEER, O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (peer < 0 || (fcntl(peer, F_GETFD) & FD_CLOEXEC) == 0) fail(13);
    close(peer);

    if (write(master, "ab\x7f""c\n", 5) != 5) fail(14);
    int avail = 0;
    if (ioctl(slave, FIONREAD, &avail) != 0 || avail != 3) fail(15);
    char buf[64] = {0};
    if (read(slave, buf, sizeof(buf)) != 3 || memcmp(buf, "ac\n", 3) != 0) fail(16);
    memset(buf, 0, sizeof(buf));
    if (read(master, buf, sizeof(buf)) != 8 || memcmp(buf, "ab\b \bc\r\n", 8) != 0) fail(17);

    if (write(slave, "hi\n", 3) != 3) fail(18);
    memset(buf, 0, sizeof(buf));
    if (read(master, buf, sizeof(buf)) != 4 || memcmp(buf, "hi\r\n", 4) != 0) fail(19);

    struct termios tio;
    if (tcgetattr(slave, &tio) != 0) fail(20);
    tio.c_lflag &= (tcflag_t)~(ICANON | ECHO | ISIG);
    tio.c_cc[VMIN] = 0;
    tio.c_cc[VTIME] = 1;
    if (tcsetattr(slave, TCSANOW, &tio) != 0) fail(21);
    if (read(slave, buf, sizeof(buf)) != 0) fail(22);

    if (write(master, "xy", 2) != 2) fail(23);
    int ep = epoll_create1(EPOLL_CLOEXEC);
    if (ep < 0) fail(24);
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    if (epoll_ctl(ep, EPOLL_CTL_ADD, slave, &ev) != 0) fail(25);
    struct epoll_event out;
    if (epoll_wait(ep, &out, 1, 500) != 1 || (out.events & EPOLLIN) == 0) fail(26);
    if (read(slave, buf, 2) != 2 || memcmp(buf, "xy", 2) != 0) fail(27);

    struct winsize ws = { .ws_row = 40, .ws_col = 120, .ws_xpixel = 0, .ws_ypixel = 0 };
    if (ioctl(master, TIOCSWINSZ, &ws) != 0) fail(28);
    struct winsize ws2;
    memset(&ws2, 0, sizeof(ws2));
    if (ioctl(slave, TIOCGWINSZ, &ws2) != 0 || ws2.ws_row != 40 || ws2.ws_col != 120) fail(29);

    close(master);
    struct pollfd pfd = { .fd = slave, .events = POLLIN };
    if (poll(&pfd, 1, 0) != 1 || (pfd.revents & POLLHUP) == 0) fail(30);
    if (read(slave, buf, sizeof(buf)) != 0) fail(31);
    close(ep);
    close(slave);
}

static void test_pty_job_control(void) {
    pid_t sess = fork();
    if (sess < 0) fail(43);
    if (sess == 0) {
        if (setsid() != getpid()) _exit(44);
        int master = open("/dev/ptmx", O_RDWR | O_NOCTTY);
        if (master < 0) _exit(40);
        int lck = 0;
        if (ioctl(master, TIOCSPTLCK, &lck) != 0) _exit(41);
        int ptn = -1;
        if (ioctl(master, TIOCGPTN, &ptn) != 0) _exit(42);
        char spath[32];
        snprintf(spath, sizeof(spath), "/dev/pts/%d", ptn);
        int slave = open(spath, O_RDWR);
        if (slave < 0) _exit(45);
        int ctty = open("/dev/tty", O_RDWR);
        if (ctty < 0) _exit(46);
        close(ctty);
        if (tcgetpgrp(slave) != getpgrp()) _exit(47);

        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = on_winch;
        if (sigaction(SIGWINCH, &sa, NULL) != 0) _exit(48);
        sa.sa_handler = on_int;
        if (sigaction(SIGINT, &sa, NULL) != 0) _exit(49);
        sa.sa_handler = on_hup;
        if (sigaction(SIGHUP, &sa, NULL) != 0) _exit(50);

        struct winsize ws = { .ws_row = 33, .ws_col = 99, .ws_xpixel = 0, .ws_ypixel = 0 };
        if (ioctl(master, TIOCSWINSZ, &ws) != 0) _exit(51);
        if (!got_winch) _exit(52);

        if (write(master, "\x03", 1) != 1) _exit(53);
        if (!got_int) _exit(54);

        int rdy[2];
        if (pipe(rdy) != 0) _exit(55);
        pid_t bg = fork();
        if (bg < 0) _exit(56);
        if (bg == 0) {
            close(master);
            close(rdy[0]);
            if (setpgid(0, 0) != 0) _exit(57);
            close(rdy[1]);
            char line[32] = {0};
            ssize_t n = read(slave, line, sizeof(line));
            if (n != 6 || memcmp(line, "fg-ok\n", 6) != 0) _exit(58);
            _exit(44);
        }
        close(rdy[1]);
        char dummy = 0;
        if (read(rdy[0], &dummy, 1) != 0) _exit(59);
        close(rdy[0]);

        int st = 0;
        if (waitpid(bg, &st, WUNTRACED) != bg || !WIFSTOPPED(st) || WSTOPSIG(st) != SIGTTIN) _exit(60);
        if (tcsetpgrp(slave, bg) != 0) _exit(61);
        if (write(master, "fg-ok\n", 6) != 6) _exit(62);
        if (kill(-bg, SIGCONT) != 0) _exit(63);
        if (waitpid(bg, &st, 0) != bg || !WIFEXITED(st) || WEXITSTATUS(st) != 44) _exit(64);

        errno = 0;
        if (tcsetpgrp(slave, getpgrp()) != -1 || errno != EIO) _exit(65);
        if (signal(SIGTTOU, SIG_IGN) == SIG_ERR) _exit(66);
        if (tcsetpgrp(slave, getpgrp()) != 0) _exit(67);
        close(master);
        if (!got_hup) _exit(68);
        close(slave);
        _exit(0);
    }
    int st = 0;
    if (waitpid(sess, &st, 0) != sess || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        fail(WIFEXITED(st) ? WEXITSTATUS(st) : 69);
    }
}

int main(void) {
    test_pty_basic();
    test_pty_job_control();
    puts("wave o13 passed");
    return 0;
}
"""
    mounts = ["--ro-dir", "/usr", "/usr"]
    for d in ("/lib", "/lib64", "/bin"):
        if os.path.isdir(d):
            mounts.extend(("--ro-dir", d, d))

    with TemporaryDirectory(prefix="knix-o13-") as scratch:
        c_path = Path(scratch) / "o13.c"
        bin_path = Path(scratch) / "o13"
        c_path.write_text(src)
        subprocess.run([*CC, "-Wall", "-Wextra", "-Werror", "-O2", c_path, "-o", bin_path], check=True)
        res = invoke("run", "--mem-limit", "128", "--max-fds", "64", "--max-procs", "16",
                     *mounts, "--", bin_path)
        assert res.returncode == 0 and res.stdout == b"wave o13 passed\n" and res.stderr == b"", res

        # Verify --tty and --stdin are mutually exclusive.
        dummy_in = Path(scratch) / "in.txt"
        dummy_in.write_bytes(b"x\n")
        bad = invoke("run", "--tty", "--stdin", dummy_in, "--", bin_path)
        assert bad.returncode == 2, bad

        # Verify --tty host bridge with real unmodified /bin/sh and /usr/bin/python3.
        sh_which = shutil.which("sh")
        if sh_which is not None:
            sh_exe = os.path.realpath(sh_which)
            if sh_exe.startswith("/usr/"):
                with apps.case("Shell", "tty"):
                    tty_sh = subprocess.run(
                        [BUILD / "knix", "run", "--tty", "--mem-limit", "128", "--max-fds", "64", "--max-procs", "16",
                         *mounts, "--", sh_exe],
                        input=b"echo KNIX_TTY_SH_OK\nexit 0\n",
                        capture_output=True,
                        timeout=10,
                    )
                    assert tty_sh.returncode == 0 and b"KNIX_TTY_SH_OK\r\n" in tty_sh.stdout, tty_sh

        py_which = shutil.which("python3")
        if py_which is not None:
            py_exe = os.path.realpath(py_which)
            if py_exe.startswith("/usr/"):
                with apps.case("Python", "tty"):
                    py_code = (
                        "import os, termios\n"
                        "assert os.isatty(0) and os.isatty(1) and os.isatty(2)\n"
                        "assert os.ttyname(0) == '/dev/pts/0'\n"
                        "assert len(termios.tcgetattr(0)) == 7\n"
                        "print('KNIX_TTY_PY_OK')\n"
                    )
                    tty_py = subprocess.run(
                        [BUILD / "knix", "run", "--tty", "--mem-limit", "256", "--max-fds", "128", "--max-procs", "8",
                         *mounts, "--", py_exe, "-I", "-B", "-c", py_code],
                        input=b"",
                        capture_output=True,
                        timeout=15,
                    )
                    assert tty_py.returncode == 0 and b"KNIX_TTY_PY_OK\r\n" in tty_py.stdout, tty_py


def check_wave_o14():
    src = r"""
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/times.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void fail(int code) { _exit(code); }

static volatile sig_atomic_t alrm_count = 0;
static volatile int last_si_code = 0;
static volatile int last_si_timerid = -1;
static volatile int last_si_overrun = -1;
static volatile uint64_t last_si_val = 0;
static volatile sig_atomic_t xfsz_count = 0;

static void on_alrm(int sig, siginfo_t *info, void *uctx) {
    (void)sig; (void)uctx;
    alrm_count++;
    if (info) {
        last_si_code = info->si_code;
        last_si_timerid = info->si_timerid;
        last_si_overrun = info->si_overrun;
        last_si_val = (uint64_t)(uintptr_t)info->si_value.sival_ptr;
    }
}

static void on_xfsz(int sig) { (void)sig; xfsz_count++; }

static void burn_cpu(void) {
    volatile uint64_t acc = 1;
    for (uint64_t i = 0; i < 8000000ULL; i++) {
        acc = acc * 6364136223846793005ULL + 1442695040888963407ULL;
    }
    if (acc == 0xdeadbeefULL) _exit(99);
}

static void test_posix_timers_and_suspend(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = on_alrm;
    sa.sa_flags = SA_SIGINFO;
    if (sigaction(SIGALRM, &sa, NULL) != 0) fail(1);

    sigset_t mask, empty, pend;
    sigemptyset(&mask);
    sigaddset(&mask, SIGALRM);
    sigemptyset(&empty);
    if (sigprocmask(SIG_SETMASK, &mask, NULL) != 0) fail(2);

    struct sigevent sev;
    memset(&sev, 0, sizeof(sev));
    sev.sigev_notify = SIGEV_SIGNAL;
    sev.sigev_signo = SIGALRM;
    sev.sigev_value.sival_ptr = (void *)(uintptr_t)0x123456789abcdef0ULL;
    int t1 = -1, t2 = -1;
    if (syscall(SYS_timer_create, CLOCK_MONOTONIC, &sev, &t1) != 0 || t1 < 0) fail(3);
    if (syscall(SYS_timer_create, CLOCK_REALTIME, NULL, &t2) != 0 || t2 < 0) fail(4);

    struct itimerspec its;
    memset(&its, 0, sizeof(its));
    its.it_value.tv_nsec = 15000000;
    if (syscall(SYS_timer_settime, t1, 0, &its, NULL) != 0) fail(5);
    struct itimerspec its2;
    memset(&its2, 0, sizeof(its2));
    its2.it_value.tv_nsec = 1;
    if (syscall(SYS_timer_settime, t2, TIMER_ABSTIME, &its2, NULL) != 0) fail(6);

    struct timespec sl = { .tv_sec = 0, .tv_nsec = 55000000 };
    if (nanosleep(&sl, NULL) != 0) fail(7);
    if (sigpending(&pend) != 0 || !sigismember(&pend, SIGALRM) || alrm_count != 0) fail(8);

    if (sigsuspend(&empty) != -1 || errno != EINTR) fail(9);
    if (alrm_count != 1 || last_si_code != SI_TIMER) fail(10);
    if (sigpending(&pend) != 0 || !sigismember(&pend, SIGALRM)) fail(11);
    if (sigsuspend(&empty) != -1 || errno != EINTR) fail(12);
    if (alrm_count != 2 || last_si_code != SI_TIMER) fail(13);
    if (sigpending(&pend) != 0 || sigismember(&pend, SIGALRM)) fail(14);

    // Periodic timer overrun accumulation while blocked.
    alrm_count = 0;
    its.it_value.tv_nsec = 10000000;
    its.it_interval.tv_nsec = 10000000;
    if (syscall(SYS_timer_settime, t1, 0, &its, NULL) != 0) fail(15);
    sl.tv_nsec = 85000000;
    if (nanosleep(&sl, NULL) != 0) fail(16);
    if (syscall(SYS_timer_getoverrun, t1) != 0) fail(17);
    if (sigsuspend(&empty) != -1 || errno != EINTR || alrm_count != 1) fail(18);
    if (last_si_timerid != t1 || last_si_val != 0x123456789abcdef0ULL || last_si_overrun < 4) fail(19);
    if (syscall(SYS_timer_getoverrun, t1) != last_si_overrun) fail(20);

    // Disarming clears pending signal; fork clears child's timers.
    memset(&its, 0, sizeof(its));
    if (syscall(SYS_timer_settime, t1, 0, &its, NULL) != 0) fail(21);
    pid_t ch = fork();
    if (ch < 0) fail(22);
    if (ch == 0) {
        struct itimerspec cur;
        if (syscall(SYS_timer_gettime, t1, &cur) != -1 || errno != EINVAL) _exit(23);
        _exit(0);
    }
    int st = 0;
    if (waitpid(ch, &st, 0) != ch || !WIFEXITED(st) || WEXITSTATUS(st) != 0) fail(24);
    if (syscall(SYS_timer_delete, t1) != 0 || syscall(SYS_timer_delete, t2) != 0) fail(25);
    if (sigprocmask(SIG_SETMASK, &empty, NULL) != 0) fail(26);
}

static void test_itimer_and_sigtimedwait_and_queue(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = on_alrm;
    sa.sa_flags = SA_SIGINFO;
    if (sigaction(SIGALRM, &sa, NULL) != 0) fail(30);
    alrm_count = 0;

    struct itimerval itv;
    memset(&itv, 0, sizeof(itv));
    itv.it_value.tv_usec = 30000;
    if (setitimer(ITIMER_REAL, &itv, NULL) != 0) fail(31);
    struct itimerval cur;
    if (getitimer(ITIMER_REAL, &cur) != 0 || cur.it_value.tv_usec == 0) fail(32);
    struct timespec sl = { .tv_sec = 0, .tv_nsec = 400000000 };
    struct timespec rem = { .tv_sec = 0, .tv_nsec = 0 };
    if (nanosleep(&sl, &rem) != -1 || errno != EINTR) fail(33);
    if (alrm_count != 1 || rem.tv_nsec == 0) fail(34);

    // rt_sigqueueinfo + rt_sigtimedwait FIFO realtime payload + standard dedup.
    int rt_sig = SIGRTMIN + 3;
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, rt_sig);
    sigaddset(&set, SIGUSR1);
    if (sigprocmask(SIG_BLOCK, &set, NULL) != 0) fail(35);

    union sigval sv1 = { .sival_ptr = (void *)(uintptr_t)0x1111222233334444ULL };
    union sigval sv2 = { .sival_ptr = (void *)(uintptr_t)0x5555666677778888ULL };
    if (sigqueue(getpid(), rt_sig, sv1) != 0) fail(36);
    if (sigqueue(getpid(), rt_sig, sv2) != 0) fail(37);
    if (sigqueue(getpid(), SIGUSR1, sv1) != 0) fail(38);
    if (sigqueue(getpid(), SIGUSR1, sv2) != 0) fail(39);

    siginfo_t si;
    struct timespec zero = { 0, 0 };
    if (sigtimedwait(&set, &si, &zero) != SIGUSR1 || si.si_code != SI_QUEUE ||
        (uint64_t)(uintptr_t)si.si_value.sival_ptr != 0x1111222233334444ULL) fail(40);
    if (sigtimedwait(&set, &si, &zero) != rt_sig || si.si_code != SI_QUEUE ||
        (uint64_t)(uintptr_t)si.si_value.sival_ptr != 0x1111222233334444ULL) fail(41);
    if (sigtimedwait(&set, &si, &zero) != rt_sig || si.si_code != SI_QUEUE ||
        (uint64_t)(uintptr_t)si.si_value.sival_ptr != 0x5555666677778888ULL) fail(42);
    if (sigtimedwait(&set, &si, &zero) != -1 || errno != EAGAIN) fail(43);

    sigset_t empty;
    sigemptyset(&empty);
    if (sigprocmask(SIG_SETMASK, &empty, NULL) != 0) fail(44);
}

static void test_cpu_time_and_rlimit_fsize_and_mounts(void) {
    struct tms t1, t2;
    clock_t c1 = times(&t1);
    burn_cpu();
    clock_t c2 = times(&t2);
    if (c1 == (clock_t)-1 || c2 == (clock_t)-1 || c2 < c1) fail(50);

    struct rusage ru;
    memset(&ru, 0xff, sizeof(ru));
    if (getrusage(RUSAGE_SELF, &ru) != 0) fail(51);
    uint64_t self_us = (uint64_t)ru.ru_utime.tv_sec * 1000000ULL + (uint64_t)ru.ru_utime.tv_usec;
    if (self_us == 0) fail(52);

    struct rusage before_ch;
    if (getrusage(RUSAGE_CHILDREN, &before_ch) != 0) fail(53);
    uint64_t before_ch_us = (uint64_t)before_ch.ru_utime.tv_sec * 1000000ULL + (uint64_t)before_ch.ru_utime.tv_usec;

    pid_t ch = fork();
    if (ch < 0) fail(53);
    if (ch == 0) {
        burn_cpu();
        _exit(7);
    }
    int st = 0;
    struct rusage cru;
    memset(&cru, 0, sizeof(cru));
    if (wait4(ch, &st, 0, &cru) != ch || !WIFEXITED(st) || WEXITSTATUS(st) != 7) fail(54);
    uint64_t ch_us = (uint64_t)cru.ru_utime.tv_sec * 1000000ULL + (uint64_t)cru.ru_utime.tv_usec;
    if (ch_us == 0) fail(55);
    struct rusage collected;
    if (getrusage(RUSAGE_CHILDREN, &collected) != 0) fail(56);
    uint64_t coll_us = (uint64_t)collected.ru_utime.tv_sec * 1000000ULL + (uint64_t)collected.ru_utime.tv_usec;
    if (coll_us < before_ch_us + ch_us) fail(56);

    // RLIMIT_FSIZE + SIGXFSZ on /work.
    if (signal(SIGXFSZ, on_xfsz) == SIG_ERR) fail(57);
    struct rlimit rl = { .rlim_cur = 10, .rlim_max = 100 };
    if (setrlimit(RLIMIT_FSIZE, &rl) != 0) fail(58);
    int fd = open("/work/fsize.bin", O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (fd < 0) fail(59);
    const char *msg = "0123456789abcdef";
    if (write(fd, msg, 16) != 10) fail(60);
    errno = 0;
    if (write(fd, "X", 1) != -1 || errno != EFBIG || xfsz_count != 1) fail(61);
    errno = 0;
    if (ftruncate(fd, 20) != -1 || errno != EFBIG || xfsz_count != 2) fail(62);
    if (ftruncate(fd, 5) != 0) fail(63);
    close(fd);

    // utimes on x86-64.
#ifdef __NR_utimes
    struct timeval tvs[2] = { { 1700000000, 123000 }, { 1700000100, 456000 } };
    if (syscall(SYS_utimes, "/work/fsize.bin", tvs) != 0) fail(64);
    struct stat ust;
    if (stat("/work/fsize.bin", &ust) != 0 || ust.st_mtime != 1700000100) fail(65);
#endif

    // /proc/self/mountinfo & /proc/mounts contain /work with matching st_dev.
    struct stat wst;
    if (stat("/work", &wst) != 0) fail(66);
    int mfd = open("/proc/self/mountinfo", O_RDONLY);
    if (mfd < 0) fail(67);
    char mbuf[4096];
    ssize_t mn = read(mfd, mbuf, sizeof(mbuf) - 1);
    close(mfd);
    if (mn <= 0) fail(68);
    mbuf[mn] = '\0';
    if (!strstr(mbuf, " /work ")) fail(69);
    int pfd = open("/proc/mounts", O_RDONLY);
    if (pfd < 0) fail(70);
    mn = read(pfd, mbuf, sizeof(mbuf) - 1);
    close(pfd);
    if (mn <= 0) fail(71);
    mbuf[mn] = '\0';
    if (!strstr(mbuf, "workspace /work ")) fail(72);
}

int main(void) {
    test_posix_timers_and_suspend();
    test_itimer_and_sigtimedwait_and_queue();
    test_cpu_time_and_rlimit_fsize_and_mounts();
    puts("wave o14 passed");
    return 0;
}
"""
    mounts = ["--ro-dir", "/usr", "/usr"]
    for d in ("/lib", "/lib64", "/bin"):
        if os.path.isdir(d):
            mounts.extend(("--ro-dir", d, d))

    with TemporaryDirectory(prefix="knix-o14-") as scratch:
        c_path = Path(scratch) / "o14.c"
        bin_path = Path(scratch) / "o14"
        work_dir = Path(scratch) / "work"
        work_dir.mkdir()
        c_path.write_text(src)
        subprocess.run([*CC, "-Wall", "-Wextra", "-Werror", "-O2", c_path, "-o", bin_path], check=True)
        res = invoke("run", "--mem-limit", "128", "--max-fds", "64", "--max-procs", "16",
                     *mounts, "--rw", work_dir, "--", bin_path)
        assert res.returncode == 0 and res.stdout == b"wave o14 passed\n" and res.stderr == b"", res

        # Verify unmodified GNU timeout (uses timer_create + sigsuspend).
        timeout_which = shutil.which("timeout")
        sleep_which = shutil.which("sleep")
        echo_which = shutil.which("echo")
        if timeout_which and sleep_which and echo_which:
            t_exe = os.path.realpath(timeout_which)
            s_exe = os.path.realpath(sleep_which)
            e_exe = os.path.realpath(echo_which)
            if t_exe.startswith("/usr/") and s_exe.startswith("/usr/") and e_exe.startswith("/usr/"):
                r_hit = invoke("run", "--mem-limit", "128", "--max-fds", "64", "--max-procs", "16",
                               *mounts, "--", t_exe, "0.08s", s_exe, "5")
                assert r_hit.returncode == 124, r_hit
                r_ok = invoke("run", "--mem-limit", "128", "--max-fds", "64", "--max-procs", "16",
                              *mounts, "--", t_exe, "2s", e_exe, "KNIX_TIMEOUT_OK")
                assert r_ok.returncode == 0 and r_ok.stdout == b"KNIX_TIMEOUT_OK\n", r_ok

        # Verify unmodified GNU df /work (reads /proc/self/mountinfo + statfs).
        df_which = shutil.which("df")
        if df_which:
            df_exe = os.path.realpath(df_which)
            if df_exe.startswith("/usr/"):
                r_df = invoke("run", "--mem-limit", "128", "--max-fds", "64", "--max-procs", "16",
                              *mounts, "--rw", work_dir, "--", df_exe, "/work")
                assert r_df.returncode == 0 and b"/work" in r_df.stdout, r_df


def check_wave_o15():
    """Verify Wave O15: MAP_SHARED (anon, /dev/zero, /work, memfd), msync, cross-process futexes + robust death, and 16 xattr syscalls."""
    src = r"""
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#ifndef SYS_setxattrat
#define SYS_setxattrat 463
#define SYS_getxattrat 464
#define SYS_listxattrat 465
#define SYS_removexattrat 466
#endif
#ifndef F_ADD_SEALS
#define F_ADD_SEALS 1033
#define F_SEAL_WRITE 0x0008
#endif
#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 1U
#define MFD_ALLOW_SEALING 2U
#endif
#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif

struct xattr_args_abi {
    uint64_t value;
    uint32_t size;
    uint32_t flags;
};

static void fail(int code) {
    fprintf(stderr, "o15 fail %d (errno=%d)\n", code, errno);
    _exit(code);
}

static long futex_call(uint32_t *uaddr, int op, uint32_t val, const struct timespec *ts, uint32_t *uaddr2, uint32_t val3) {
    return syscall(SYS_futex, uaddr, op, val, ts, uaddr2, val3);
}

static void test_anon_and_devzero_shared(void) {
    uint32_t *p = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) fail(1);
    p[0] = 0;
    p[1024] = 0;

    if (msync(p, 0, MS_SYNC) != 0) fail(2);
    if (msync((char *)p + 1, 4096, MS_SYNC) != -1 || errno != EINVAL) fail(3);
    if (msync(p, 4096, MS_ASYNC | MS_SYNC) != -1 || errno != EINVAL) fail(4);
    if (msync(p, 4096, 8) != -1 || errno != EINVAL) fail(5);
    if (msync(p, 8192, MS_SYNC) != 0) fail(6);
    if (mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_SHARED | MAP_ANONYMOUS, -1, 0) != MAP_FAILED || errno != EACCES) fail(7);

    pid_t pid = fork();
    if (pid < 0) fail(8);
    if (pid == 0) {
        p[0] = 1;
        futex_call(&p[0], FUTEX_WAKE, 1, NULL, NULL, 0);
        if (futex_call(&p[1024], FUTEX_WAIT_BITSET, 0, NULL, NULL, 0x4) != 0) _exit(9);
        p[1024] = 0x55aa1234U;
        _exit(0);
    }
    struct timespec ts = { .tv_sec = 2, .tv_nsec = 0 };
    while (p[0] == 0) {
        long r = futex_call(&p[0], FUTEX_WAIT, 0, &ts, NULL, 0);
        if (r < 0 && errno != EAGAIN) fail(10);
    }
    // Wrong bitset and private wake must not wake shared waiter.
    if (futex_call(&p[1024], FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0) != 0) fail(11);
    if (futex_call(&p[1024], FUTEX_WAKE_BITSET, 1, NULL, NULL, 0x2) != 0) fail(12);
    int woken = 0;
    for (int i = 0; i < 100 && !woken; i++) {
        long w = futex_call(&p[1024], FUTEX_WAKE_BITSET, 1, NULL, NULL, 0x4);
        if (w == 1) { woken = 1; break; }
        struct timespec sl = { 0, 5000000 };
        nanosleep(&sl, NULL);
    }
    if (!woken) fail(13);
    int st = 0;
    if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0) fail(14);
    if (p[1024] != 0x55aa1234U) fail(15);
    if (munmap(p, 8192) != 0) fail(16);
    if (msync(p, 4096, MS_SYNC) != -1 || errno != ENOMEM) fail(17);

    // /dev/zero MAP_SHARED
    int zfd = open("/dev/zero", O_RDWR);
    if (zfd < 0) fail(18);
    uint32_t *zp = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, zfd, 0);
    close(zfd);
    if (zp == MAP_FAILED) fail(19);
    pid = fork();
    if (pid < 0) fail(20);
    if (pid == 0) {
        zp[0] = 0xfeedfaceU;
        _exit(0);
    }
    if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0) fail(21);
    if (zp[0] != 0xfeedfaceU) fail(22);
    munmap(zp, 4096);
}

static void test_file_and_memfd_shared(void) {
    int fd = open("/work/shared-o15.bin", O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (fd < 0 || ftruncate(fd, 8192) != 0) fail(30);

    // O_RDONLY fd mapped MAP_SHARED|PROT_READ must reject mprotect escalation to PROT_WRITE.
    int rfd = open("/work/shared-o15.bin", O_RDONLY);
    if (rfd < 0) fail(31);
    void *rp = mmap(NULL, 4096, PROT_READ, MAP_SHARED, rfd, 0);
    if (rp == MAP_FAILED) fail(32);
    if (mprotect(rp, 4096, PROT_READ | PROT_WRITE) != -1 || errno != EACCES) fail(33);
    if (mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, rfd, 0) != MAP_FAILED || errno != EACCES) fail(34);
    if (mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_SHARED, fd, 0) != MAP_FAILED || errno != EACCES) fail(35);

    uint32_t *a = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    uint32_t *b = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 4096);
    if (a == MAP_FAILED || b == MAP_FAILED) fail(36);

    // Map write -> pread & msync & RO view coherence.
    memcpy(a, "KNIX-MAP-SYNC", 13);
    if (msync(a, 4096, MS_SYNC) != 0) fail(37);
    char buf[32] = {0};
    if (pread(fd, buf, 13, 0) != 13 || memcmp(buf, "KNIX-MAP-SYNC", 13) != 0) fail(38);
    if (memcmp(rp, "KNIX-MAP-SYNC", 13) != 0) fail(39);

    // pwrite -> live MAP_SHARED view coherence.
    if (pwrite(fd, "FROM-PWRITE!!", 13, 0) != 13) fail(40);
    if (memcmp(a, "FROM-PWRITE!!", 13) != 0 || memcmp(rp, "FROM-PWRITE!!", 13) != 0) fail(41);

    // Cross-process shared futex + robust owner death across aliased file offsets.
    a[0] = 0;
    a[1024] = 0;
    pid_t pid = fork();
    if (pid < 0) fail(42);
    if (pid == 0) {
        struct robust_list_head head;
        struct robust_list node;
        node.next = &head.list;
        head.list.next = &node;
        head.futex_offset = (long)((char *)&a[1024] - (char *)&node);
        head.list_op_pending = NULL;
        if (syscall(SYS_set_robust_list, &head, sizeof(head)) != 0) _exit(43);
        a[1024] = FUTEX_WAITERS | (uint32_t)getpid();
        a[0] = 1;
        futex_call(&a[0], FUTEX_WAKE, 1, NULL, NULL, 0);
        struct timespec sl = { 0, 80000000 };
        nanosleep(&sl, NULL);
        _exit(11);
    }
    struct timespec ts = { .tv_sec = 2, .tv_nsec = 0 };
    while (a[0] == 0) {
        long r = futex_call(&a[0], FUTEX_WAIT, 0, &ts, NULL, 0);
        if (r < 0 && errno != EAGAIN) fail(44);
    }
    long w = futex_call(&b[0], FUTEX_WAIT, FUTEX_WAITERS | (uint32_t)pid, &ts, NULL, 0);
    if (w != 0) fail(45);
    if (b[0] != (FUTEX_WAITERS | FUTEX_OWNER_DIED)) fail(46);
    int st = 0;
    if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 11) fail(47);

    // Truncating zeroes tail in live mapping.
    if (ftruncate(fd, 4096) != 0) fail(48);
    if (b[0] != 0) fail(49);
    munmap(a, 8192);
    munmap(b, 4096);
    munmap(rp, 4096);
    close(rfd);
    close(fd);

    // memfd MAP_SHARED + F_SEAL_WRITE EBUSY / EPERM enforcement.
    int mfd = (int)syscall(SYS_memfd_create, "shared-mfd", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (mfd < 0 || ftruncate(mfd, 4096) != 0) fail(50);
    char *mp = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
    if (mp == MAP_FAILED) fail(51);
    memcpy(mp, "MEMFD-SHARED", 12);
    if (fcntl(mfd, F_ADD_SEALS, F_SEAL_WRITE) != -1 || errno != EBUSY) fail(52);
    if (msync(mp, 4096, MS_SYNC) != 0) fail(53);
    memset(buf, 0, sizeof(buf));
    if (pread(mfd, buf, 12, 0) != 12 || memcmp(buf, "MEMFD-SHARED", 12) != 0) fail(54);
    munmap(mp, 4096);
    if (fcntl(mfd, F_ADD_SEALS, F_SEAL_WRITE) != 0) fail(55);
    if (mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0) != MAP_FAILED || errno != EPERM) fail(56);
    // Read-only MAP_SHARED on sealed memfd still succeeds.
    char *mro = mmap(NULL, 4096, PROT_READ, MAP_SHARED, mfd, 0);
    if (mro == MAP_FAILED || memcmp(mro, "MEMFD-SHARED", 12) != 0) fail(57);
    munmap(mro, 4096);
    close(mfd);
}

static void test_xattrs(int phase) {
    const char *file = "/work/o15-xa.bin";
    const char *alias = "/work/o15-xa-alias.bin";
    const char *linkp = "/work/o15-xa-link";
    const char *dirp = "/work/o15-xa-dir";
    char buf[128];

    if (phase == 1) {
        int fd = open(file, O_CREAT | O_RDWR | O_TRUNC, 0644);
        if (fd < 0) fail(60);
        if (fsetxattr(fd, "user.Tag", "val1", 4, XATTR_CREATE) != 0) fail(61);
        if (setxattr(file, "user.Tag", "x", 1, XATTR_CREATE) != -1 || errno != EEXIST) fail(62);
        if (setxattr(file, "user.tag", "", 0, XATTR_REPLACE) != -1 || errno != ENODATA) fail(63);
        if (setxattr(file, "user.tag", "val2", 4, XATTR_CREATE) != 0) fail(64);
        memset(buf, 0, sizeof(buf));
        if (fgetxattr(fd, "user.Tag", buf, sizeof(buf)) != 4 || memcmp(buf, "val1", 4) != 0) fail(65);
        if (getxattr(file, "user.Tag", buf, 3) != -1 || errno != ERANGE) fail(66);
        if (flistxattr(fd, buf, sizeof(buf)) != 18 || memcmp(buf, "user.Tag\0user.tag\0", 18) != 0) fail(67);

        if (link(file, alias) != 0 || symlink("o15-xa.bin", linkp) != 0 || mkdir(dirp, 0755) != 0) fail(68);
        if (lsetxattr(dirp, "user.dir", "d", 1, 0) != 0 || lgetxattr(dirp, "user.dir", buf, sizeof(buf)) != 1 ||
            lremovexattr(dirp, "user.dir") != 0 || rmdir(dirp) != 0) fail(69);
        if (getxattr(linkp, "user.Tag", buf, sizeof(buf)) != 4) fail(70);
        if (llistxattr(linkp, buf, sizeof(buf)) != 0 ||
            lgetxattr(linkp, "user.Tag", buf, sizeof(buf)) != -1 || errno != ENODATA ||
            lsetxattr(linkp, "user.Tag", "x", 1, 0) != -1 || errno != EPERM ||
            lremovexattr(linkp, "user.Tag") != -1 || errno != EPERM) fail(71);

        // *xattrat + O_PATH -> EBADF
        struct xattr_args_abi set_a = { .value = (uint64_t)(uintptr_t)"atval", .size = 5, .flags = XATTR_REPLACE };
        if (syscall(SYS_setxattrat, fd, "", AT_EMPTY_PATH, "user.tag", &set_a, sizeof(set_a)) != 0) fail(72);
        memset(buf, 0, sizeof(buf));
        struct xattr_args_abi get_a = { .value = (uint64_t)(uintptr_t)buf, .size = sizeof(buf), .flags = 0 };
        if (syscall(SYS_getxattrat, AT_FDCWD, alias, 0, "user.tag", &get_a, sizeof(get_a)) != 5 ||
            memcmp(buf, "atval", 5) != 0) fail(73);
        if (syscall(SYS_listxattrat, fd, "", AT_EMPTY_PATH, buf, sizeof(buf)) != 18) fail(74);
        if (syscall(SYS_removexattrat, AT_FDCWD, alias, 0, "user.tag") != 0) fail(75);
        int pfd = open(alias, O_PATH);
        if (pfd < 0) fail(76);
        if (fgetxattr(pfd, "user.Tag", buf, sizeof(buf)) != -1 || errno != EBADF) fail(77);
        if (syscall(SYS_getxattrat, pfd, "", AT_EMPTY_PATH, "user.Tag", &get_a, sizeof(get_a)) != -1 || errno != EBADF) fail(78);
        close(pfd);

        // memfd xattrs + read-only grant EROFS
        int mfd = (int)syscall(SYS_memfd_create, "xa-mfd", MFD_CLOEXEC);
        if (mfd < 0 || fsetxattr(mfd, "user.m", "ok", 2, 0) != 0 ||
            fgetxattr(mfd, "user.m", buf, sizeof(buf)) != 2 || memcmp(buf, "ok", 2) != 0) fail(79);
        close(mfd);
        if (setxattr("/granted.txt", "user.Tag", "no", 2, 0) != -1 || errno != EROFS) fail(80);
        if (getxattr("/granted.txt", "user.Tag", buf, sizeof(buf)) != -1 || errno != ENODATA) fail(81);
        close(fd);
    } else if (phase == 2) {
        // Root phase (--uid 0): trusted.* namespace
        if (geteuid() != 0) fail(82);
        if (setxattr(alias, "trusted.sec", "root", 4, XATTR_CREATE) != 0) fail(83);
        memset(buf, 0, sizeof(buf));
        if (getxattr(alias, "trusted.sec", buf, sizeof(buf)) != 4 || memcmp(buf, "root", 4) != 0) fail(84);
        if (listxattr(alias, buf, sizeof(buf)) != 21 || memcmp(buf, "trusted.sec\0user.Tag\0", 21) != 0) fail(85);
    } else if (phase == 3) {
        // Non-owner phase (--uid 4243): trusted hidden, user.* read-only (EACCES on write)
        if (getxattr(alias, "trusted.sec", buf, sizeof(buf)) != -1 || errno != ENODATA) fail(86);
        if (setxattr(alias, "trusted.sec", "x", 1, 0) != -1 || errno != EPERM) fail(87);
        if (setxattr(alias, "user.Tag", "x", 1, 0) != -1 || errno != EACCES) fail(88);
        if (getxattr(alias, "user.Tag", buf, sizeof(buf)) != 4 || memcmp(buf, "val1", 4) != 0) fail(89);
        if (listxattr(alias, buf, sizeof(buf)) != 9 || memcmp(buf, "user.Tag\0", 9) != 0) fail(90);
    }
}

int main(int argc, char **argv) {
    int phase = (argc > 1) ? atoi(argv[1]) : 1;
    if (phase == 1) {
        test_anon_and_devzero_shared();
        test_file_and_memfd_shared();
    }
    test_xattrs(phase);
    printf("wave o15 phase %d passed\n", phase);
    return 0;
}
"""
    mounts = ["--ro-dir", "/usr", "/usr"]
    for d in ("/lib", "/lib64", "/bin"):
        if os.path.isdir(d):
            mounts.extend(("--ro-dir", d, d))

    with TemporaryDirectory(prefix="knix-o15-", dir=str(BUILD)) as scratch:
        c_path = Path(scratch) / "o15.c"
        bin_path = Path(scratch) / "o15"
        work_dir = Path(scratch) / "work"
        snap = Path(scratch) / "snap.txt"
        work_dir.mkdir()
        snap.write_bytes(b"snapshot")
        c_path.write_text(src)
        subprocess.run([*CC, "-Wall", "-Wextra", "-Werror", "-O2", c_path, "-o", bin_path], check=True)
        r1 = invoke("run", "--mem-limit", "128", "--max-fds", "64", "--max-procs", "16",
                    *mounts, "--ro", "/granted.txt", snap, "--rw", work_dir, "--", bin_path, "1")
        assert r1.returncode == 0 and r1.stdout == b"wave o15 phase 1 passed\n" and r1.stderr == b"", r1
        r2 = invoke("run", "--mem-limit", "128", "--max-fds", "64", "--max-procs", "16",
                    *mounts, "--rw", work_dir, "--uid", "0", "--gid", "0", "--", bin_path, "2")
        assert r2.returncode == 0 and r2.stdout == b"wave o15 phase 2 passed\n" and r2.stderr == b"", r2
        r3 = invoke("run", "--mem-limit", "128", "--max-fds", "64", "--max-procs", "16",
                    *mounts, "--rw", work_dir, "--uid", "4243", "--gid", "702", "--", bin_path, "3")
        assert r3.returncode == 0 and r3.stdout == b"wave o15 phase 3 passed\n" and r3.stderr == b"", r3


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
            nested = invoke("run", "--ro-dir", "/mnt", root, "--ro-dir", "/mnt/sub", root / "sub",
                            "--", files, "/mnt/sub/one")
            assert nested.returncode == 0 and nested.stdout == b"file contracts passed\n", nested
            # Duplicate mount points and collisions with file grants are still invalid.
            for bad in (
                ("--ro-dir", "/", root),
                ("--ro-dir", "/mnt", root / "missing"),
                ("--ro-dir", "/mnt", root, "--ro-dir", "/mnt", root / "sub"),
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


def check_process_grant(*guest):
    for limit in ("16", "17", "64"):
        result = invoke("run", "--max-procs", limit, *guest)
        assert result.returncode == 42 and not result.stderr, (limit, result)
    rejected = invoke("run", "--max-procs", "65", *guest)
    assert rejected.returncode == 2 and not rejected.stdout, rejected


def check_x86_64():
    hello = build_fixture("hello")
    check_process_grant("--", hello, "x")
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
    check_process_grant("--ro", "/input", contents, "--", hello, "/input")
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


def check_sha256_hw_abi():
    """Verify Linux hardware SHA-256 ABI (x86-64 SHA-NI / ARM64 v8-crypto) bit-for-bit against FIPS 180-4."""
    import hashlib
    abi_s = BUILD / "knix-linux-abi.S"
    if not abi_s.is_file():
        return
    with TemporaryDirectory(prefix="knix-sha256-abi-") as td:
        c_src = Path(td) / "test_sha256.c"
        exe = Path(td) / "test_sha256"
        c_src.write_text(
            "#include <stdint.h>\n#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n"
            "extern int32_t knix_arm64_has_sha2(void);\n"
            "extern void knix_arm64_sha256_blocks(uint32_t *state, const uint8_t *data, uint64_t blocks);\n"
            "int main(int argc, char **argv) {\n"
            "    int has = knix_arm64_has_sha2();\n"
            "    if (has != 0 && has != 1) return 2;\n"
            "    if (!has) { printf(\"NO_HW\\n\"); return 0; }\n"
            "    uint32_t h[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};\n"
            "    knix_arm64_sha256_blocks(h, (const uint8_t *)\"\", 0);\n"
            "    if (h[0] != 0x6a09e667 || h[7] != 0x5be0cd19) return 3;\n"
            "    FILE *f = fopen(argv[1], \"rb\"); if (!f) return 4;\n"
            "    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);\n"
            "    if (n <= 0 || (n % 64) != 0) return 5;\n"
            "    uint8_t *buf = (uint8_t *)malloc((size_t)n);\n"
            "    if (!buf || fread(buf, 1, (size_t)n, f) != (size_t)n) return 6;\n"
            "    fclose(f);\n"
            "    knix_arm64_sha256_blocks(h, buf, (uint64_t)(n / 64));\n"
            "    for (int i = 0; i < 8; i++) printf(\"%08x\", h[i]);\n"
            "    printf(\"\\n\"); free(buf); return 0;\n"
            "}\n",
            encoding="utf-8",
        )
        subprocess.run([*CC, "-O2", "-DKNIX_LINUX_NATIVE_BUILD", str(c_src), str(abi_s), "-o", str(exe)], check=True)
        # Test 1-block ("abc"), 2-block ("abcd..."), and 100-block payload with standard SHA-256 padding.
        for payload in (
            b"abc",
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            bytes((i * 131 + 17) & 0xFF for i in range(6340)),
        ):
            bits = len(payload) * 8
            pad_len = (56 - (len(payload) + 1) % 64) % 64
            padded = payload + b"\x80" + (b"\x00" * pad_len) + bits.to_bytes(8, "big")
            pfile = Path(td) / "in.bin"
            pfile.write_bytes(padded)
            res = subprocess.run([str(exe), str(pfile)], capture_output=True, text=True, check=True, timeout=5)
            out = res.stdout.strip()
            if out == "NO_HW":
                return
            assert out == hashlib.sha256(payload).hexdigest(), (len(payload), out, hashlib.sha256(payload).hexdigest())


if __name__ == "__main__":
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    FIXTURES.mkdir(parents=True, exist_ok=True)
    if platform.machine() == "aarch64":
        check_aarch64()
    else:
        check_x86_64()
    check_sha256_hw_abi()
    check_device_projection()
    check_entropy()
    check_static_musl()
    check_ro_dir()
    check_dynamic_glibc()
    check_image_residency()
    apps = app_report.start(BUILD)
    check_real_workloads()
    check_rw_workspace()
    check_pipes_and_readiness()
    check_python_and_runtime()
    check_unix_sockets()
    check_multiprocess()
    check_script_reexec()
    check_git_and_toolchains()
    check_wave_o12()
    check_wave_o13()
    apps.finish()
    check_wave_o14()
    check_wave_o15()
    print("Linux ELF runner integration passed")
