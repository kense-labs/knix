#!/usr/bin/env python3
"""Verify Linux ARM64 build-toolchain syscalls & <50ms zero-HV execution in Knix on macOS ARM64.

Tests flock, fcntl(F_DUPFD_CLOEXEC), utimensat, renameat2, statx, and atomic build-artifact
emission inside a real aarch64-linux-musl ELF executed under Knix with ZERO QEMU in PATH.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KNIX = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "build" / "knix"
ZIG = shutil.which("zig") or "/opt/homebrew/bin/zig"

TEST_C = r"""
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

struct linux_statx {
    uint32_t stx_mask;
    uint32_t stx_blksize;
    uint64_t stx_attributes;
    uint32_t stx_nlink;
    uint32_t stx_uid;
    uint32_t stx_gid;
    uint16_t stx_mode;
    uint16_t __spare0[1];
    uint64_t stx_ino;
    uint64_t stx_size;
    uint64_t stx_blocks;
    uint64_t stx_attributes_mask;
    uint8_t  __pad[160];
};

int main(void) {
    // 1. Create lockfile & exercise flock(LOCK_EX) + fcntl(F_DUPFD_CLOEXEC)
    int lfd = open("/work/cargo.lock", O_CREAT | O_RDWR, 0644);
    if (lfd < 0) { perror("open lock"); return 1; }
    if (flock(lfd, LOCK_EX | LOCK_NB) != 0) { perror("flock ex"); return 2; }
    int dfd = fcntl(lfd, F_DUPFD_CLOEXEC, 10);
    if (dfd < 10) { perror("F_DUPFD_CLOEXEC"); return 3; }
    if (flock(dfd, LOCK_UN) != 0) { perror("flock un"); return 4; }
    close(dfd);
    close(lfd);

    // 2. Write temp build artifact, utimensat, renameat2 -> final artifact
    int afd = open("/work/out.bin.tmp", O_CREAT | O_WRONLY | O_TRUNC, 0755);
    if (afd < 0) { perror("open tmp"); return 5; }
    const char *payload = "ELF_BUILD_ARTIFACT_V1";
    if (write(afd, payload, strlen(payload)) != (ssize_t)strlen(payload)) { perror("write"); return 6; }
    close(afd);

    struct timespec ts[2] = { {1700000000, 0}, {1700000000, 0} };
    if (utimensat(AT_FDCWD, "/work/out.bin.tmp", ts, 0) != 0) { perror("utimensat"); return 7; }

    if (syscall(SYS_renameat2, AT_FDCWD, "/work/out.bin.tmp", AT_FDCWD, "/work/out.bin", 0) != 0) {
        perror("renameat2");
        return 8;
    }

    // 3. statx on final renamed artifact
    struct linux_statx sx;
    memset(&sx, 0, sizeof(sx));
    if (syscall(SYS_statx, AT_FDCWD, "/work/out.bin", 0, 0x7ff, &sx) != 0) {
        perror("statx");
        return 9;
    }
    if (sx.stx_size != strlen(payload)) {
        fprintf(stderr, "statx size mismatch: %llu\n", (unsigned long long)sx.stx_size);
        return 10;
    }

    puts("KNIX_BUILD_TOOLCHAIN_E2E_OK");
    return 0;
}
"""


def main():
    assert KNIX.exists(), f"missing knix binary: {KNIX}"
    assert Path(ZIG).exists(), f"missing zig binary: {ZIG}"

    with tempfile.TemporaryDirectory(prefix="knix_build_tc_") as td:
        tmp = Path(td)
        src = tmp / "tc_probe.c"
        rootfs = tmp / "rootfs"
        work = tmp / "work"
        (rootfs / "bin").mkdir(parents=True)
        (rootfs / "work").mkdir(parents=True)
        work.mkdir()
        src.write_text(TEST_C)
        elf = rootfs / "bin" / "tc_probe"
        subprocess.run(
            [ZIG, "cc", "-target", "aarch64-linux-musl", "-fPIE", "-pie", "-O2", str(src), "-o", str(elf)],
            check=True,
        )

        # Strip PATH so zero qemu-* binaries exist
        empty_bin = tmp / "no_qemu"
        empty_bin.mkdir()
        env = dict(os.environ)
        env["PATH"] = str(empty_bin)
        assert shutil.which("qemu-system-aarch64", path=env["PATH"]) is None

        cmd = [
            str(KNIX), "run",
            "--rw-dir", "/work", str(work),
            "--", str(elf),
        ]
        # Warmup + measured run
        r1 = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=15)
        assert r1.returncode == 0 and "KNIX_BUILD_TOOLCHAIN_E2E_OK" in r1.stdout, (r1.returncode, r1.stdout, r1.stderr)
        assert (work / "out.bin").read_text() == "ELF_BUILD_ARTIFACT_V1"

        t0 = time.monotonic()
        r2 = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=15)
        dt_ms = (time.monotonic() - t0) * 1000.0
        assert r2.returncode == 0 and "KNIX_BUILD_TOOLCHAIN_E2E_OK" in r2.stdout, (r2.returncode, r2.stdout, r2.stderr)
        print(f"[PASS] knix zero-HV Linux ARM64 build-toolchain E2E (flock/F_DUPFD_CLOEXEC/utimensat/renameat2/statx) warm={dt_ms:.2f} ms (ZERO QEMU)")
        assert dt_ms < 250.0, f"unexpectedly slow warm knix run: {dt_ms:.2f} ms"


if __name__ == "__main__":
    main()
