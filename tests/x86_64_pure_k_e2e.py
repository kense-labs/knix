#!/usr/bin/env python3
"""Pure-K `kx86` userspace x86_64 -> ARM64 ELF64 E2E verification (ZERO QEMU).

Compiles real static `x86_64-linux-musl` ELF64 binaries using `zig cc -O2` and
executes them via Pure-K `knix/build/kx86` under a stripped Zero-QEMU PATH.
Also verifies static Linux ARM64 binary `knix/build/kx86-linux-arm64` ELF header.
"""
from __future__ import annotations

import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

KNIX_DIR = Path(__file__).resolve().parent.parent
KX86_BIN = KNIX_DIR / "build" / "kx86"
KX86_LINUX_ARM64 = KNIX_DIR / "build" / "kx86-linux-arm64"

PROG_MAIN = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>
#include <fcntl.h>
#include <unistd.h>

static uint64_t fib(int n) {
    uint64_t a = 0, b = 1;
    for (int i = 2; i <= n; i++) {
        uint64_t c = a + b;
        a = b;
        b = c;
    }
    return n <= 0 ? 0 : b;
}

static uint64_t mix_alu(uint64_t x) {
    uint64_t acc = 0x123456789ABCDEF0ULL;
    for (int i = 1; i <= 64; i++) {
        uint64_t v = (x * (uint64_t)i) ^ (acc >> 7);
        acc = (acc + (v / (uint64_t)(i + 3))) ^ __builtin_bswap64(v);
        acc += (uint64_t)__builtin_popcountll(acc);
    }
    return acc;
}

int main(int argc, char **argv) {
    struct utsname u;
    memset(&u, 0, sizeof(u));
    if (uname(&u) != 0) return 10;

    uint32_t *arr = (uint32_t *)malloc(256 * sizeof(uint32_t));
    if (!arr) return 11;
    for (uint32_t i = 0; i < 256; i++) arr[i] = i * 3u + 1u;
    uint64_t vec_sum = 0;
    for (uint32_t i = 0; i < 256; i++) vec_sum += arr[i];
    free(arr);

    char fbuf[64];
    memset(fbuf, 0, sizeof(fbuf));
    if (argc > 2) {
        int fd = open(argv[2], O_RDONLY);
        if (fd < 0) return 12;
        ssize_t n = read(fd, fbuf, sizeof(fbuf) - 1);
        close(fd);
        if (n <= 0) return 13;
        while (n > 0 && (fbuf[n - 1] == '\n' || fbuf[n - 1] == '\r')) fbuf[--n] = 0;
    }

    printf("ARCH=%s SYS=%s FIB40=%llu VEC=%llu ALU=%016llx ARG1=%s FILE=%s\n",
           u.machine, u.sysname,
           (unsigned long long)fib(40),
           (unsigned long long)vec_sum,
           (unsigned long long)mix_alu(0xCAFEBABEULL),
           argc > 1 ? argv[1] : "none",
           fbuf[0] ? fbuf : "none");
    return 0;
}
"""

PROG_EXIT42 = r"""
int main(int argc, char **argv) {
    (void)argv;
    return 40 + argc;
}
"""


def expected_alu(x: int) -> int:
    mask = (1 << 64) - 1
    acc = 0x123456789ABCDEF0
    for i in range(1, 65):
        v = ((x * i) & mask) ^ (acc >> 7)
        bswap = int.from_bytes(v.to_bytes(8, "little"), "big")
        acc = ((acc + (v // (i + 3))) & mask) ^ bswap
        acc = (acc + bin(acc).count("1")) & mask
    return acc


def build_zero_qemu_env(tmp_bin: Path) -> dict[str, str]:
    tmp_bin.mkdir(parents=True, exist_ok=True)
    for tool in ("env", "sh"):
        p = shutil.which(tool)
        if p:
            dst = tmp_bin / tool
            if not dst.exists():
                os.symlink(p, dst)
    env = dict(os.environ)
    env["PATH"] = str(tmp_bin)
    # Fail closed if any qemu binary is visible in the runtime PATH
    assert shutil.which("qemu-x86_64", path=env["PATH"]) is None
    assert shutil.which("qemu-system-x86_64", path=env["PATH"]) is None
    return env


def main() -> int:
    assert KX86_BIN.is_file(), f"missing {KX86_BIN}"
    assert KX86_LINUX_ARM64.is_file(), f"missing {KX86_LINUX_ARM64}"

    # 1. Verify kx86-linux-arm64 is a static ELF64 EM_AARCH64 (183) binary
    hdr = KX86_LINUX_ARM64.read_bytes()[:64]
    assert hdr[:4] == b"\x7fELF" and hdr[4] == 2 and hdr[5] == 1, "not ELF64 LE"
    e_machine = struct.unpack_from("<H", hdr, 18)[0]
    assert e_machine == 183, f"expected EM_AARCH64 (183), got {e_machine}"
    print(f"[PASS] kx86-linux-arm64 verified: ELF64 EM_AARCH64 static ({KX86_LINUX_ARM64.stat().st_size} bytes)")

    zig = shutil.which("zig")
    assert zig, "zig compiler not found in PATH"

    with tempfile.TemporaryDirectory(prefix="kx86-purek-e2e-") as td:
        tdir = Path(td)
        zero_env = build_zero_qemu_env(tdir / "zero-bin")

        # 2. Compile real static x86_64-linux-musl binaries with -O2 (triggers SSE2/BT/POPCNT/BSWAP)
        src1 = tdir / "suite.c"
        bin1 = tdir / "suite-x64.elf"
        src1.write_text(PROG_MAIN)
        subprocess.run(
            [zig, "cc", "-target", "x86_64-linux-musl", "-static", "-O2", str(src1), "-o", str(bin1)],
            check=True,
        )

        # Verify compiled fixture really is EM_X86_64 (62)
        b1_hdr = bin1.read_bytes()[:64]
        assert struct.unpack_from("<H", b1_hdr, 18)[0] == 62, "fixture is not EM_X86_64"

        sentinel = tdir / "input.txt"
        sentinel.write_text("kense-pure-k-zero-qemu-2026\n")

        t0 = time.monotonic()
        r1 = subprocess.run(
            [str(KX86_BIN), str(bin1), "hello-kx86", str(sentinel)],
            env=zero_env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        dt_ms = (time.monotonic() - t0) * 1000.0
        if r1.returncode != 0:
            print(f"[FAIL] suite-x64 rc={r1.returncode} stdout={r1.stdout!r} stderr={r1.stderr!r}")
            return 1

        exp_vec = sum(i * 3 + 1 for i in range(256))
        exp_alu = f"{expected_alu(0xCAFEBABE):016x}"
        exp_line = f"ARCH=x86_64 SYS=Linux FIB40=102334155 VEC={exp_vec} ALU={exp_alu} ARG1=hello-kx86 FILE=kense-pure-k-zero-qemu-2026"
        got = r1.stdout.strip()
        assert got == exp_line, f"mismatch!\n  expected: {exp_line}\n  got:      {got}"
        print(f"[PASS] x86_64-linux-musl -O2 suite exact match in {dt_ms:.1f}ms: {got}")

        # 3. Non-zero exit code propagation
        src2 = tdir / "exit42.c"
        bin2 = tdir / "exit42-x64.elf"
        src2.write_text(PROG_EXIT42)
        subprocess.run(
            [zig, "cc", "-target", "x86_64-linux-musl", "-static", "-O2", str(src2), "-o", str(bin2)],
            check=True,
        )
        r2 = subprocess.run(
            [str(KX86_BIN), str(bin2), "a"],
            env=zero_env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert r2.returncode == 42, f"expected exit 42, got {r2.returncode}: {r2.stderr}"
        print("[PASS] x86_64 exit code propagation verified (exit=42)")

        # 4. Fail-closed invalid ELF rejection
        bad = tdir / "not-an-elf.bin"
        bad.write_bytes(b"NOT_AN_ELF_FILE")
        r3 = subprocess.run(
            [str(KX86_BIN), str(bad)],
            env=zero_env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert r3.returncode != 0 and "invalid ELF magic" in r3.stderr
        print("[PASS] fail-closed non-ELF rejection verified")

    print("ALL 4/4 Pure-K kx86 Zero-QEMU x86_64 E2E checks PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
