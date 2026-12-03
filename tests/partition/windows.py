"""Qualify the hypervisor transport on an x64 Windows host."""

import argparse
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("knix", type=Path, help="path to the Windows guest runner")
    parser.add_argument("--zig", default="zig")
    parser.add_argument("--glibc-root", type=Path, help="root containing a matching Linux x86-64 loader and libc")
    args = parser.parse_args()
    if os.name != "nt":
        raise SystemExit("This test requires x64 Windows with the hypervisor platform enabled")
    knix = args.knix.resolve(strict=True)

    def check(name, command, code, output=None):
        result = subprocess.run([knix, *command], capture_output=True, timeout=12)
        if result.returncode != code or (output is not None and result.stdout != output):
            raise SystemExit(f"{name}: {result}")
        print(f"Windows {name}: pass")
        return result

    with TemporaryDirectory(prefix="knix-") as directory:
        work = Path(directory)
        fixtures = ROOT / "tests" / "fixtures"
        linux = [args.zig, "cc", "-target", "x86_64-linux-musl", "-nostdlib", "-Wl,-e,_start"]
        static = [*linux, "-static", "-no-pie"]
        for name in ("hello", "files", "policy", "fault", "loop", "quota", "pages", "file_pages", "protected_page", "signals"):
            subprocess.run(
                [*static, fixtures / f"{name}.S", "-o", work / name], check=True,
            )
        for name in ("threads", "thread_exit", "futex", "futex_signal"):
            subprocess.run([*static, fixtures / f"{name}.S", "-o", work / name], check=True)
        contents = work / "data"
        contents.write_bytes(b"abcdef")
        grants = ["--ro", "/input", contents]
        check("inspect", ["inspect", work / "hello"], 0)
        check("syscall and return", ["run", "--", work / "hello", "x"], 42, b"hello from knix\n")
        check("read-only file", ["run", *grants, "--", work / "files", "/input"], 0, b"file contracts passed\n")
        check("policy", ["run", *grants, "--", work / "policy"], 0, b"")
        check("anonymous pages", ["run", "--", work / "pages"], 0, b"ok")
        check("private file pages", ["run", *grants, "--", work / "file_pages", "/input"],
              0, b"private file mapping passed\n")
        directories = work / "directories"
        subprocess.run([args.zig, "cc", "-target", "x86_64-linux-musl", "-O2", "-static", "-no-pie",
                        fixtures / "directories_c.c", "-o", directories], check=True)
        directory_grants = [word for name in ("top", "sub/one", "sub/two")
                            for word in ("--ro", f"/tree/{name}", contents)]
        directory_output = b"guest directory snapshots passed\n"
        check("directories", ["run", *directory_grants, "--", directories, "/tree", "guest"], 42, directory_output)
        for define, status in (("READ_BEYOND_EOF", 135), ("WRITE_BEYOND_EOF", 139)):
            program = work / define.lower()
            subprocess.run([*static, f"-D{define}", fixtures / "file_pages.S", "-o", program], check=True)
            check(program.name, ["run", *grants, "--", program, "/input"], status)
        check("revoked page write permission", ["run", "--", work / "protected_page"], 139)
        revoked = work / "revoked-thread-page"
        subprocess.run([*static, "-DREVOKE_ACROSS_THREADS", fixtures / "protected_page.S", "-o", revoked], check=True)
        check("revoked write on another thread", ["run", "--", revoked], 139, b"")
        check("guest signal delivery", ["run", "--", work / "signals"], 42, b"guest signal delivery passed\n")
        check("guest threads and TLS", ["run", "--", work / "threads"], 42, b"guest threads and TLS passed\n")
        clone3 = work / "clone3"
        subprocess.run([args.zig, "cc", "-target", "x86_64-linux-musl", "-O2", "-static", "-no-pie",
                        fixtures / "clone3_c.c", "-o", clone3], check=True)
        check("clone3", ["run", "--", clone3], 42, b"guest clone3 threads and ABI passed\n")
        check("guest thread exit", ["run", "--", work / "thread_exit"], 17, b"guest group outlived its leader\n")
        check("futex wait and wake", ["run", "--", work / "futex"], 42, b"guest futex wait and wake passed\n")
        check("interrupted futex", ["run", "--", work / "futex_signal"], 42, b"guest futex signal passed\n")
        check("restarted futex", ["run", "--", work / "futex_signal", "restart"], 42, b"guest futex signal passed\n")
        pthread_output = b"guest pthread condition and join passed\n"
        pthread_musl = work / "pthread-musl"
        subprocess.run([args.zig, "cc", "-target", "x86_64-linux-musl", "-O2", "-static", "-no-pie", "-pthread",
                        fixtures / "pthread_c.c", "-o", pthread_musl], check=True)
        check("musl pthread", ["run", "--", pthread_musl], 42, pthread_output)
        robust_musl = work / "robust-musl"
        subprocess.run([args.zig, "cc", "-target", "x86_64-linux-musl", "-O2", "-static", "-no-pie", "-pthread",
                        fixtures / "robust_futex_c.c", "-o", robust_musl], check=True)
        robust_output = b"guest robust futex recovery passed\n"
        check("musl robust mutex", ["run", "--", robust_musl], 42, robust_output)
        check("robust pending lock", ["run", "--", robust_musl, "pending"], 42, robust_output)
        check("robust pending unlock", ["run", "--", robust_musl, "unlocked"], 42, robust_output)
        for define, status, output in (("NESTED_DELIVERY", 42, b"guest signal delivery passed\n"),
                                       ("TERMINATE_SIGNAL", 143, b""),
                                       ("BAD_SIGNAL_RIP", 139, b""), ("BAD_SIGNAL_MXCSR", 139, b"")):
            program = work / define.lower()
            subprocess.run([*static, f"-D{define}", fixtures / "signals.S", "-o", program], check=True)
            check(program.name, ["run", "--", program], status, output)
        check("invalid opcode", ["run", "--", work / "fault"], 132)
        for define, status in (("DIVIDE_ZERO", 136), ("SIMD_INVALID", 136), ("BREAKPOINT", 133), ("SINGLE_STEP", 133)):
            program = work / define.lower()
            subprocess.run([*static, f"-D{define}", fixtures / "fault.S", "-o", program], check=True)
            check(program.name, ["run", "--", program], status)
        caught = ("INVALID_OPCODE", "DIVIDE", "PROTECTION", "UNMAPPED_PAGE", "REPAIR_PAGE", "FILE_HOLE", "MISSING_STACK")
        for define in (*caught, "BLOCKED_FAULT", "IGNORED_FAULT"):
            program = work / f"sync_{define.lower()}"
            subprocess.run([*static, f"-D{define}", fixtures / "synchronous_signals.S", "-o", program], check=True)
            command = ["run", *grants, "--", program, "/input"] if define == "FILE_HOLE" else ["run", "--", program]
            check(program.name, command, 42 if define in caught else 132, b"")
        check("CPU deadline", ["run", "--", work / "loop"], 124)

        interpreter = work / "interpreter.so"
        program = work / "dynamic-entry"
        guest_path = "/knix-test-interpreter.so"
        subprocess.run([*linux, "-shared", fixtures / "interpreter.S", "-o", interpreter], check=True)
        subprocess.run([*linux, "-no-pie", f"-Wl,--dynamic-linker,{guest_path}",
                        fixtures / "dynamic_entry.S", "-Wl,--no-as-needed", interpreter, "-o", program], check=True)
        denied = check("interpreter requires a grant", ["run", "--", program], 126, b"")
        if b"requires a read-only file grant" not in denied.stderr:
            raise SystemExit(f"interpreter grant: unexpected diagnostic {denied.stderr!r}")
        check("interpreter handoff", ["run", "--ro", guest_path, interpreter, "--", program],
              42, b"ELF interpreter handoff passed\n")

        if args.glibc_root:
            glibc = work / "dynamic-glibc"
            subprocess.run([args.zig, "cc", "-target", "x86_64-linux-gnu.2.34", "-O2", "-no-pie",
                            fixtures / "static_c.c", "-o", glibc], check=True)
            loader = "/lib64/ld-linux-x86-64.so.2"
            libc = "/lib/x86_64-linux-gnu/libc.so.6"
            loader_grant = ["--ro", loader, args.glibc_root / loader.lstrip("/")]
            libc_grant = ["--ro", libc, args.glibc_root / libc.lstrip("/")]
            check("libc requires a grant", ["run", *loader_grant, "--", glibc], 127, b"")
            check("dynamic glibc with TLS", ["run", *loader_grant, *libc_grant, "--", glibc],
                  42, b"static C with TLS passed\n")
            pthread_glibc = work / "pthread-glibc"
            subprocess.run([args.zig, "cc", "-target", "x86_64-linux-gnu.2.34", "-O2", "-no-pie", "-pthread",
                            fixtures / "pthread_c.c", "-o", pthread_glibc], check=True)
            check("glibc pthread", ["run", *loader_grant, *libc_grant, "--", pthread_glibc], 42, pthread_output)
            dirs_glibc = work / "directories-glibc"
            subprocess.run([args.zig, "cc", "-target", "x86_64-linux-gnu.2.34", "-O2", "-no-pie",
                            fixtures / "directories_c.c", "-o", dirs_glibc], check=True)
            check("glibc directories", ["run", *loader_grant, *libc_grant, *directory_grants,
                                         "--", dirs_glibc, "/tree", "guest"], 42, directory_output)
            robust_glibc = work / "robust-glibc"
            subprocess.run([args.zig, "cc", "-target", "x86_64-linux-gnu.2.34", "-O2", "-no-pie", "-pthread",
                            fixtures / "robust_futex_c.c", "-o", robust_glibc], check=True)
            check("glibc robust mutex", ["run", *loader_grant, *libc_grant, "--", robust_glibc], 42, robust_output)

        with subprocess.Popen([knix, "run", "--", work / "quota"], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as runner:
            try:
                if runner.wait(timeout=12) != 124 or b"timed out" not in runner.stderr.read():
                    raise SystemExit("Windows blocked output missed the guest deadline")
                print("Windows blocked output deadline: pass")
            finally:
                if runner.poll() is None:
                    runner.kill()
                    runner.wait(timeout=3)


if __name__ == "__main__":
    main()
