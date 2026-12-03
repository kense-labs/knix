"""Cross-build Knix and run contract fixtures in a disposable x86-64 VM."""

import argparse
import gzip
import os
from pathlib import Path
import stat
import subprocess

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "build" / "vm"
SOURCE = ROOT / "tests" / "fixtures"
GLIBC_LOADER = "lib64/ld-linux-x86-64.so.2"
GLIBC_LIBRARY = "lib/x86_64-linux-gnu/libc.so.6"
ASSEMBLY = (
    "hello", "fault", "loop", "files", "policy", "quota", "short_read", "pages",
    "protected_page", "file_pages", "signals", "threads", "thread_exit", "futex", "futex_signal",
)


def run(*args):
    subprocess.run(args, cwd=ROOT, check=True)


def compile_guest(compiler, glibc_root):
    OUT.mkdir(parents=True, exist_ok=True)
    cc = ("zig", "cc", "-target", "x86_64-linux-musl")
    native = ("-O2", "-s", "-static")
    run(*cc, *native, ROOT / "tests" / "vm" / "init.c", "-o", OUT / "init")
    run(*cc, *native, "-fPIE", "-pie", ROOT / "src" / "platform" / "bootstrap.c",
        "-o", OUT / "knix-bootstrap")
    run(compiler, "-o", OUT / "knix.c", "--standalone", "--offline", ROOT / "knix.k")
    run(*cc, *native, OUT / "knix.c", ROOT / "src" / "platform" / "native.c", "-o", OUT / "knix")
    run(*cc, *native, "-no-pie", SOURCE / "static_c.c", "-o", OUT / "static-c")
    run(*cc, *native, "-no-pie", "-pthread", SOURCE / "pthread_c.c", "-o", OUT / "pthread-musl")
    if glibc_root:
        run("zig", "cc", "-target", "x86_64-linux-gnu", "-O2", "-no-pie", SOURCE / "static_c.c",
            "-o", OUT / "dynamic-glibc")
        run("zig", "cc", "-target", "x86_64-linux-gnu.2.34", "-O2", "-no-pie", "-pthread",
            SOURCE / "pthread_c.c", "-o", OUT / "pthread-glibc")

    for fixture in ASSEMBLY:
        run(*cc, "-nostdlib", "-static", "-no-pie", "-Wl,-e,_start",
            SOURCE / f"{fixture}.S", "-o", OUT / fixture)

    interpreter = OUT / "interpreter.so"
    run(*cc, "-nostdlib", "-shared", "-Wl,-e,_start", SOURCE / "interpreter.S", "-o", interpreter)
    run(*cc, "-nostdlib", "-no-pie", "-Wl,-e,_start", "-Wl,--dynamic-linker,/interpreter",
        SOURCE / "dynamic_entry.S", "-Wl,--no-as-needed", interpreter, "-o", OUT / "dynamic-entry")


def initramfs(glibc_root):
    archive = bytearray()

    def entry(name, content, mode, rmajor=0, rminor=0):
        label = name.encode() + b"\0"
        fields = (len(archive) + 1, mode, 0, 0, 1, 0, len(content), 0, 0, rmajor, rminor, len(label), 0)
        archive.extend(b"070701" + "".join(f"{value:08x}" for value in fields).encode())
        archive.extend(label)
        archive.extend(bytes(-len(archive) % 4))
        archive.extend(content)
        archive.extend(bytes(-len(archive) % 4))

    entry("dev", b"", stat.S_IFDIR | 0o755)
    entry("proc", b"", stat.S_IFDIR | 0o555)
    entry("dev/console", b"", stat.S_IFCHR | 0o600, 5, 1)
    entry("dev/null", b"", stat.S_IFCHR | 0o666, 1, 3)
    for binary in ("init", "knix", "knix-bootstrap", "static-c", "pthread-musl", "dynamic-entry", *ASSEMBLY):
        entry(binary, (OUT / binary).read_bytes(), stat.S_IFREG | 0o755)
    entry("interpreter", (OUT / "interpreter.so").read_bytes(), stat.S_IFREG | 0o755)
    entry("bad", b"\x7fELF", stat.S_IFREG | 0o644)
    entry("data", b"abcdef", stat.S_IFREG | 0o644)
    if glibc_root:
        for directory in ("lib64", "lib", "lib/x86_64-linux-gnu"):
            entry(directory, b"", stat.S_IFDIR | 0o755)
        for library in (GLIBC_LOADER, GLIBC_LIBRARY):
            entry(library, (glibc_root / library).read_bytes(), stat.S_IFREG | 0o755)
        entry("dynamic-glibc", (OUT / "dynamic-glibc").read_bytes(), stat.S_IFREG | 0o755)
        entry("pthread-glibc", (OUT / "pthread-glibc").read_bytes(), stat.S_IFREG | 0o755)
    entry("TRAILER!!!", b"", 0)
    path = OUT / "initramfs.cpio.gz"
    path.write_bytes(gzip.compress(archive, mtime=0))
    return path


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("kernel", type=Path, help="x86-64 Linux bzImage with initramfs support")
    cli.add_argument("--k", default=os.environ.get("KNIX_K"), help="path to the K compiler")
    cli.add_argument("--glibc-root", type=Path, help="root containing the Linux x86-64 glibc loader and libc")
    args = cli.parse_args()
    kernel = args.kernel.resolve(strict=True)

    compiler = args.k or subprocess.check_output(
        ["sh", ROOT / "scripts" / "toolchain.sh"], cwd=ROOT, text=True,
    ).strip()
    if os.sep in compiler:
        compiler = Path(compiler).resolve(strict=True)

    compile_guest(compiler, args.glibc_root)
    result = subprocess.run(
        ["qemu-system-x86_64", "-machine", "q35,accel=tcg", "-cpu", "max", "-m", "384",
         "-smp", "1", "-nic", "none", "-display", "none", "-monitor", "none",
         "-serial", "stdio", "-no-reboot", "-kernel", kernel, "-initrd", initramfs(args.glibc_root),
         "-append", "console=ttyS0 rdinit=/init panic=1 oops=panic quiet"],
        cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=90,
    )
    print(result.stdout, end="")
    (OUT / "console.log").write_text(result.stdout)
    if result.returncode != 0 or "KNIX_VM_PASS" not in result.stdout or "KNIX_VM_FAIL" in result.stdout:
        raise SystemExit("Knix VM integration failed")


if __name__ == "__main__":
    main()
