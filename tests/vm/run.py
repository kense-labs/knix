"""Cross-build Knix and run contract fixtures in a disposable Linux VM."""

import argparse
import os
from pathlib import Path
import shlex
import stat
import subprocess
import sys

from initramfs import Initramfs

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "tests" / "fixtures"
PLATFORM = ROOT / "src" / "platform"
GLIBC_LOADER = {"x86_64": "lib64/ld-linux-x86-64.so.2", "aarch64": "lib/ld-linux-aarch64.so.1"}
ASSEMBLY = (
    "hello", "fault", "loop", "files", "policy", "quota", "short_read", "pages",
    "protected_page", "file_pages", "signals", "threads", "thread_exit", "futex", "futex_signal",
)
X86_EXCEPTIONS = ("DIVIDE_ZERO", "BREAKPOINT", "SINGLE_STEP")
CAUGHT_EXCEPTIONS = ("INVALID_OPCODE", "DIVIDE", "PROTECTION", "UNMAPPED_PAGE", "REPAIR_PAGE", "FILE_HOLE",
                     "MISSING_STACK", "BLOCKED_FAULT", "IGNORED_FAULT")


def run(*args, stdout=None):
    subprocess.run(args, cwd=ROOT, check=True, stdout=stdout)


def build_k_fixture(compiler, cc, source, executable, mode):
    environment = {**os.environ, "K": str(compiler), "CC": shlex.join(cc), "KFLAGS": "--offline"}
    subprocess.run([sys.executable, SOURCE / "build.py", SOURCE / source, executable, mode],
                   cwd=ROOT, env=environment, check=True)


def compile_runner(out, cc, native, compiler):
    bootstrap_layout = out / "bootstrap-abi-check.c"
    with bootstrap_layout.open("wb") as generated:
        run(compiler, "run", ROOT / "tests" / "abi" / "layout.k", "--offline", "--", "linux", stdout=generated)
    run(*cc, "-c", bootstrap_layout, "-o", out / "bootstrap-abi-check.o")
    run(*cc, "-DKNIX_LINUX_NATIVE_BUILD", "-c", PLATFORM / "native.c", "-o", out / "linux-host-abi-check.o")
    run(*cc, "-DKNIX_LINUX_NATIVE_BUILD", "-c", PLATFORM / "linux_file.c", "-o", out / "linux-file-abi-check.o")
    abi = out / "knix-linux-abi.S"
    with abi.open("wb") as assembly:
        run(compiler, "run", ROOT / "scripts" / "linux_abi.k", "--offline", stdout=assembly)
    run(compiler, "-o", out / "knix-bootstrap.c", "--standalone", "--stack-reserve", "64K", "--offline",
        ROOT / "knix_bootstrap.k")
    run(*cc, *native, "-fPIE", "-pie", "-DKNIX_BUILD_BOOTSTRAP", out / "knix-bootstrap.c", abi,
        "-pthread", "-lm", "-o", out / "knix-bootstrap")
    run(compiler, "-o", out / "knix.c", "--standalone", "--offline", ROOT / "knix_linux.k")
    run(*cc, *native, "-DKNIX_LINUX_NATIVE_BUILD", out / "knix.c", abi, "-pthread", "-lm", "-o", out / "knix")
    return abi


def compile_guest(out, arch, compiler, glibc_root):
    out.mkdir(parents=True, exist_ok=True)
    cc = ("zig", "cc", "-target", f"{arch}-linux-musl")
    native = ("-O2", "-s", "-static")
    raw = ("-nostdlib", "-static", "-no-pie", "-Wl,-e,_start")
    abi = compile_runner(out, cc, native, compiler)
    run(compiler, "-o", out / "init.c", "--standalone", "--offline", ROOT / "tests" / "vm" / "init.k")
    run(*cc, *native, "-DKNIX_BUILD_UNPRIVILEGED", out / "init.c", abi, "-o", out / "init")
    build_k_fixture(compiler, cc, "tls.k", out / "static-c", "static")
    build_k_fixture(compiler, cc, "directories.k", out / "directories", "static")
    build_k_fixture(compiler, cc, "clone3.k", out / "clone3", "static")
    build_k_fixture(compiler, cc, "thread_condition.k", out / "pthread-musl", "static")
    build_k_fixture(compiler, cc, "robust_mutex.k", out / "robust-musl", "static")
    if glibc_root:
        gnu = ("zig", "cc", "-target", f"{arch}-linux-gnu.2.34", "-O2", "-no-pie")
        build_k_fixture(compiler, gnu, "tls.k", out / "dynamic-glibc", "dynamic")
        build_k_fixture(compiler, gnu, "directories.k", out / "directories-glibc", "dynamic")
        build_k_fixture(compiler, gnu, "thread_condition.k", out / "pthread-glibc", "dynamic")
        build_k_fixture(compiler, gnu, "robust_mutex.k", out / "robust-glibc", "dynamic")
    if arch == "aarch64":
        run(*cc, *raw, SOURCE / "hello_arm64.S", "-o", out / "hello-arm64")
        run(*cc, *raw, "-DFAULT=1", SOURCE / "hello_arm64.S", "-o", out / "fault-arm64")
        run(*cc, *raw, "-DLOOP=1", SOURCE / "hello_arm64.S", "-o", out / "loop-arm64")
        run(*cc, *raw, "-DNETWORK=1", SOURCE / "hello_arm64.S", "-o", out / "network-arm64")
        run("zig", "cc", "-target", "x86_64-linux-musl", *raw,
            SOURCE / "hello.S", "-o", out / "hello-x86")
        build_k_fixture(compiler, cc, "file_stat.k", out / "pages-c", "static")
        build_k_fixture(compiler, cc, "signal_stack.k", out / "signals-musl", "static")
        build_k_fixture(compiler, cc, "futex_interrupt.k", out / "futex-signals-c", "static")
        if glibc_root:
            build_k_fixture(compiler, gnu, "signal_stack.k", out / "signals-glibc", "dynamic")
        return ("static-c", "directories", "clone3", "hello-arm64", "fault-arm64", "loop-arm64", "network-arm64", "hello-x86", "pages-c",
                "pthread-musl", "robust-musl", "signals-musl", "futex-signals-c")

    for fixture in ASSEMBLY:
        run(*cc, *raw, SOURCE / f"{fixture}.S", "-o", out / fixture)
    for exception in X86_EXCEPTIONS:
        run(*cc, *raw, f"-D{exception}", SOURCE / "fault.S", "-o", out / exception.lower())
    for exception in CAUGHT_EXCEPTIONS:
        run(*cc, *raw, f"-D{exception}", SOURCE / "synchronous_signals.S", "-o", out / f"sync_{exception.lower()}")
    run(*cc, *raw, "-DREAD_BEYOND_EOF", SOURCE / "file_pages.S", "-o", out / "file_eof")
    run(*cc, *raw, "-DWRITE_BEYOND_EOF", SOURCE / "file_pages.S", "-o", out / "file_eof_write")

    run(compiler, "-o", out / "knix-snp-report.c", "--standalone", "--offline", ROOT / "snp_report_linux.k")
    run(*cc, *native, out / "knix-snp-report.c", abi, "-o", out / "knix-snp-report")
    interpreter = out / "interpreter.so"
    run(*cc, "-nostdlib", "-shared", "-Wl,-e,_start", SOURCE / "interpreter.S", "-o", interpreter)
    run(*cc, "-nostdlib", "-no-pie", "-Wl,-e,_start", "-Wl,--dynamic-linker,/interpreter",
        SOURCE / "dynamic_entry.S", "-Wl,--no-as-needed", interpreter, "-o", out / "dynamic-entry")
    return ("static-c", "directories", "clone3", "pthread-musl", "robust-musl", "dynamic-entry", "knix-snp-report", "file_eof", "file_eof_write",
            *ASSEMBLY, *(exception.lower() for exception in X86_EXCEPTIONS),
            *(f"sync_{exception.lower()}" for exception in CAUGHT_EXCEPTIONS))


def initramfs(out, arch, fixtures, glibc_root):
    archive = Initramfs()
    entry = archive.entry

    entry("dev", b"", stat.S_IFDIR | 0o755)
    entry("proc", b"", stat.S_IFDIR | 0o555)
    entry("dev/console", b"", stat.S_IFCHR | 0o600, 5, 1)
    entry("dev/null", b"", stat.S_IFCHR | 0o666, 1, 3)
    for binary in ("init", "knix", "knix-bootstrap", *fixtures):
        entry(binary, (out / binary).read_bytes(), stat.S_IFREG | 0o755)
    if "dynamic-entry" in fixtures:
        entry("interpreter", (out / "interpreter.so").read_bytes(), stat.S_IFREG | 0o755)
    if "knix-snp-report" in fixtures:
        entry("tmp", b"", stat.S_IFDIR | 0o777)
        entry("challenge", bytes(range(64)), stat.S_IFREG | 0o644)
    entry("bad", b"\x7fELF", stat.S_IFREG | 0o644)
    entry("data", b"abcdef", stat.S_IFREG | 0o644)
    for directory in ("tree", "tree/sub"):
        entry(directory, b"", stat.S_IFDIR | 0o755)
    for path in ("tree/top", "tree/sub/one", "tree/sub/two"):
        entry(path, b"abcdef", stat.S_IFREG | 0o644)
    if glibc_root:
        library_dir = f"lib/{arch}-linux-gnu"
        if arch == "x86_64":
            entry("lib64", b"", stat.S_IFDIR | 0o755)
        for directory in ("lib", library_dir):
            entry(directory, b"", stat.S_IFDIR | 0o755)
        for library in (GLIBC_LOADER[arch], f"{library_dir}/libc.so.6"):
            entry(library, (glibc_root / library).read_bytes(), stat.S_IFREG | 0o755)
        entry("dynamic-glibc", (out / "dynamic-glibc").read_bytes(), stat.S_IFREG | 0o755)
        entry("directories-glibc", (out / "directories-glibc").read_bytes(), stat.S_IFREG | 0o755)
        entry("pthread-glibc", (out / "pthread-glibc").read_bytes(), stat.S_IFREG | 0o755)
        entry("robust-glibc", (out / "robust-glibc").read_bytes(), stat.S_IFREG | 0o755)
        if arch == "aarch64":
            entry("signals-glibc", (out / "signals-glibc").read_bytes(), stat.S_IFREG | 0o755)
    return archive.write(out / "initramfs.cpio.gz")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("kernel", type=Path, help="Linux bzImage (x86-64) or 4 KiB-page Image (AArch64)")
    cli.add_argument("--arch", choices=("x86_64", "aarch64"), default="x86_64")
    cli.add_argument("--accel", choices=("tcg", "hvf", "kvm"), default="tcg")
    cli.add_argument("--k", default=os.environ.get("KNIX_K"), help="path to the K compiler")
    cli.add_argument("--glibc-root", type=Path, help="root containing the matching Linux glibc loader and libc")
    args = cli.parse_args()
    kernel = args.kernel.resolve(strict=True)

    compiler = args.k or subprocess.check_output(
        ["sh", ROOT / "scripts" / "toolchain.sh"], cwd=ROOT, text=True,
    ).strip()
    if os.sep in compiler:
        compiler = Path(compiler).resolve(strict=True)

    arm = args.arch == "aarch64"
    out = ROOT / "build" / ("vm-aarch64" if arm else "vm")
    fixtures = compile_guest(out, args.arch, compiler, args.glibc_root)
    machine = "virt" if arm else "q35"
    console = "ttyAMA0" if arm else "ttyS0"
    result = subprocess.run(
        [f"qemu-system-{args.arch}", "-machine", f"{machine},accel={args.accel}",
         "-cpu", "max" if args.accel == "tcg" else "host", "-m", "384",
         "-smp", "1", "-nic", "none", "-display", "none", "-monitor", "none",
         "-serial", "stdio", "-no-reboot", "-kernel", kernel,
         "-initrd", initramfs(out, args.arch, fixtures, args.glibc_root),
         "-append", f"console={console} rdinit=/init panic=1 oops=panic quiet"],
        cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=90,
    )
    print(result.stdout, end="")
    (out / "console.log").write_text(result.stdout)
    if result.returncode != 0 or "KNIX_VM_PASS" not in result.stdout or "KNIX_VM_FAIL" in result.stdout:
        raise SystemExit("Knix VM integration failed")


if __name__ == "__main__":
    main()
