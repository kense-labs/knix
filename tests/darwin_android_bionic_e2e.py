#!/usr/bin/env python3
"""Verify Android Bionic / NDK syscall extensions (memfd_create, PR_SET_VMA, /dev/log/*, /dev/__properties__) in Knix on macOS ARM64."""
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
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef PR_SET_VMA
#define PR_SET_VMA 0x53564d41
#endif
#ifndef PR_SET_VMA_ANON_NAME
#define PR_SET_VMA_ANON_NAME 0
#endif

int main(void) {
    // 1. Android Bionic prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, ...)
    void *p = mmap(NULL, 16384, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) { perror("mmap"); return 1; }
    if (prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, (unsigned long)p, 16384, (unsigned long)"bionic_alloc") != 0) {
        perror("prctl(PR_SET_VMA)");
        return 2;
    }
    munmap(p, 16384);

    // 2. Linux arm64 memfd_create (nr=279) + ftruncate + write + lseek + read + fstat + mmap + dup
    int mfd = (int)syscall(SYS_memfd_create, "kmob_frame_ring", 1 /* MFD_CLOEXEC */);
    if (mfd < 0) { perror("memfd_create"); return 3; }
    if (ftruncate(mfd, 4096) != 0) { perror("ftruncate"); return 4; }
    const char *msg = "KMOB_V3_BIONIC_OK";
    if (write(mfd, msg, strlen(msg)) != (ssize_t)strlen(msg)) { perror("write"); return 5; }
    if (lseek(mfd, 0, SEEK_SET) != 0) { perror("lseek"); return 6; }
    char buf[64] = {0};
    if (read(mfd, buf, strlen(msg)) != (ssize_t)strlen(msg)) { perror("read"); return 7; }
    if (strcmp(buf, msg) != 0) { fprintf(stderr, "read mismatch: %s\n", buf); return 8; }
    struct stat st;
    if (fstat(mfd, &st) != 0 || st.st_size != 4096) { perror("fstat"); return 9; }
    char *mp = mmap(NULL, 16384, PROT_READ, MAP_PRIVATE, mfd, 0);
    if (mp == MAP_FAILED) { perror("mmap(memfd)"); return 10; }
    if (memcmp(mp, msg, strlen(msg)) != 0) { fprintf(stderr, "mmap mismatch\n"); return 11; }
    munmap(mp, 16384);
    int mfd2 = dup(mfd);
    if (mfd2 < 0) { perror("dup"); return 12; }
    close(mfd);
    if (lseek(mfd2, 0, SEEK_SET) != 0) { perror("lseek dup"); return 13; }
    memset(buf, 0, sizeof(buf));
    if (read(mfd2, buf, strlen(msg)) != (ssize_t)strlen(msg) || strcmp(buf, msg) != 0) return 14;
    close(mfd2);

    // 3. Invalid flags rejected fail-closed
    if (syscall(SYS_memfd_create, "bad", 0x100) != -1 || errno != EINVAL) {
        fprintf(stderr, "expected EINVAL on invalid memfd flags\n");
        return 15;
    }

    // 4. Android /dev/log/main sink & /dev/__properties__ read-only
    int lfd = open("/dev/log/main", O_WRONLY);
    if (lfd < 0 || write(lfd, "hello logcat\n", 13) != 13) { perror("/dev/log/main"); return 16; }
    close(lfd);
    int pfd = open("/dev/__properties__", O_RDONLY);
    if (pfd < 0) { perror("/dev/__properties__"); return 17; }
    close(pfd);
    if (open("/dev/__properties__", O_WRONLY) >= 0) {
        fprintf(stderr, "/dev/__properties__ must be read-only\n");
        return 18;
    }

    puts("KNIX_ANDROID_BIONIC_EXT_OK");
    return 0;
}
"""

def main() -> None:
    assert KNIX.is_file(), f"missing knix binary: {KNIX}"
    with tempfile.TemporaryDirectory(prefix="knix-bionic-e2e-") as td:
        tmp = Path(td)
        cfile = tmp / "bionic_test.c"
        elf = tmp / "bionic_test.elf"
        cfile.write_text(TEST_C)
        subprocess.run([ZIG, "cc", "-target", "aarch64-linux-musl", "-fPIE", "-pie", "-O2", str(cfile), "-o", str(elf)], check=True)
        t0 = time.perf_counter()
        res = subprocess.run([str(KNIX), "run", "--", str(elf)], capture_output=True, text=True, timeout=10)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        assert res.returncode == 0 and "KNIX_ANDROID_BIONIC_EXT_OK" in res.stdout, (res.returncode, res.stdout, res.stderr)
        print(f"[PASS] knix Android Bionic extensions (memfd_create/PR_SET_VMA/dev-log/properties) verified in {dt_ms:.2f}ms")

if __name__ == "__main__":
    main()
