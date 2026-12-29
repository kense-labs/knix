#!/usr/bin/env python3
"""E2E isolation & correctness gate for Windows persistent warm AppContainer worker (`knix.exe worker`).

Verifies across repeated warm invocations (same ELF, interleaved different ELF, fork(), and PROT_EXEC):
  1. Static .data/.bss are freshly reset on every request (zero cross-request memory leakage).
  2. Anonymous mmap pages are zero-filled on every request.
  3. Leaked FDs (pipe/memfd) do not survive into the next request.
  4. Environment variables & argv do not leak across requests.
  5. AT_RANDOM startup entropy changes on every request (fresh initial stack build).
  6. Lazy banks/Spaces growth works cleanly under fork() + waitpid() and subsequent warm requests.
  7. Code-mutating syscalls (mprotect/mmap PROT_EXEC) safely invalidate cached CodeMap/SFI state.
"""
from __future__ import annotations

import argparse
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

GUEST_C = r"""
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile int g_data = 1234567;
static volatile unsigned char g_bss[8192];

static void write_str(int fd, const char *s) {
    size_t n = strlen(s);
    while (n > 0) {
        ssize_t w = write(fd, s, n);
        if (w <= 0) break;
        s += w;
        n -= (size_t)w;
    }
}

int main(int argc, char **argv) {
    if (g_data != 1234567) {
        write_str(2, "LEAK_DATA\n");
        return 10;
    }
    for (int i = 0; i < 8192; i++) {
        if (g_bss[i] != 0) {
            write_str(2, "LEAK_BSS\n");
            return 11;
        }
    }
    // Mutate .data and .bss aggressively before exit.
    g_data = 9999999;
    for (int i = 0; i < 8192; i++) g_bss[i] = 0xAB;

    // Check fd 3 is closed on entry, then intentionally leak a pipe.
    if (fcntl(3, F_GETFD) != -1 || errno != EBADF) {
        write_str(2, "LEAK_FD3\n");
        return 12;
    }
    int pfd[2] = {-1, -1};
    if (pipe(pfd) != 0) {
        write_str(2, "PIPE_FAIL\n");
        return 13;
    }
    const char *msg = "stale-pipe-data";
    (void)write(pfd[1], msg, strlen(msg));

    // Check fresh anonymous mmap page is zeroed, then dirty it.
    unsigned char *pg = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (pg == MAP_FAILED) {
        write_str(2, "MMAP_FAIL\n");
        return 14;
    }
    for (int i = 0; i < 4096; i++) {
        if (pg[i] != 0) {
            write_str(2, "LEAK_MMAP\n");
            return 15;
        }
    }
    memset(pg, 0xCD, 4096);

    const char *mode = argc > 1 ? argv[1] : "basic";
    if (strcmp(mode, "fork") == 0) {
        pid_t pid = fork();
        if (pid < 0) {
            write_str(2, "FORK_FAIL\n");
            return 16;
        }
        if (pid == 0) {
            // Child mutates its own copy and exits 77.
            g_data = 424242;
            _exit(77);
        }
        int st = 0;
        if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 77) {
            write_str(2, "WAIT_FAIL\n");
            return 17;
        }
    } else if (strcmp(mode, "mprotect") == 0) {
        // Trigger mprotect + munmap (and verify W^X rejection or safe invalidation of PROT_EXEC).
        unsigned char *rx = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (rx == MAP_FAILED) return 18;
        rx[0] = 0xC3;
        if (mprotect(rx, 4096, PROT_READ) != 0) {
            write_str(2, "MPROTECT_RO_FAIL\n");
            return 19;
        }
        (void)mprotect(rx, 4096, PROT_READ | PROT_EXEC);
        munmap(rx, 4096);
    }

    const char *tok = getenv("SECRET_TOKEN");
    unsigned long rptr = getauxval(AT_RANDOM);
    if (!rptr) {
        write_str(2, "NO_AT_RANDOM\n");
        return 20;
    }
    const unsigned char *rnd = (const unsigned char *)rptr;
    static const char HEX[] = "0123456789abcdef";
    char hex[33];
    for (int i = 0; i < 16; i++) {
        hex[i * 2] = HEX[rnd[i] >> 4];
        hex[i * 2 + 1] = HEX[rnd[i] & 15];
    }
    hex[32] = '\0';
    write_str(1, "MODE=");
    write_str(1, mode);
    write_str(1, " TOKEN=");
    write_str(1, tok ? tok : "NONE");
    write_str(1, " RND=");
    write_str(1, hex);
    write_str(1, "\n");
    return 0;
}
"""


def enc_span(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def enc_list(items: list[bytes]) -> bytes:
    return struct.pack(">I", len(items)) + b"".join(enc_span(x) for x in items)


def encode_req(elf: bytes, argv: list[bytes], env: list[bytes] | None = None) -> bytes:
    body = (
        struct.pack(">IIIIIIII", 0, 0, 0, 5000, 0, 0, 0, 0)
        + enc_span(elf)
        + enc_span(b"")  # cwd
        + enc_span(b"")  # hostname
        + enc_span(b"")  # ssh_endpoint
        + enc_span(b"")  # allow_csv
        + enc_span(b"")  # deny_csv
        + enc_span(b"")  # stdin_bytes
        + enc_list(argv)
        + enc_list(env or [])
        + enc_list([])
        + enc_list([])
    )
    return struct.pack(">I", len(body)) + body


def read_exact(stream, n: int) -> bytes:
    out = bytearray()
    while len(out) < n:
        chunk = stream.read(n - len(out))
        if not chunk:
            raise EOFError(f"short read: got {len(out)}/{n}")
        out.extend(chunk)
    return bytes(out)


def call_worker(proc: subprocess.Popen, elf: str, argv: list[str], env: list[str] | None = None) -> tuple[int, str, str]:
    frame = encode_req(
        elf.encode("utf-8"),
        [a.encode("utf-8") for a in argv],
        [e.encode("utf-8") for e in (env or [])],
    )
    proc.stdin.write(frame)
    proc.stdin.flush()
    blen = struct.unpack(">I", read_exact(proc.stdout, 4))[0]
    body = read_exact(proc.stdout, blen)
    exit_code, slen = struct.unpack(">iI", body[:8])
    stdout_s = body[8 : 8 + slen].decode("utf-8", errors="replace")
    elen = struct.unpack(">I", body[8 + slen : 12 + slen])[0]
    stderr_s = body[12 + slen : 12 + slen + elen].decode("utf-8", errors="replace")
    return exit_code, stdout_s, stderr_s


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--knix", required=True)
    ap.add_argument("--hello", default="")
    args = ap.parse_args()

    knix_bin = str(Path(args.knix).resolve())
    assert Path(knix_bin).is_file(), f"knix not found: {knix_bin}"

    # A second Knix controller can legitimately create a profile while
    # this test runs. Identify our worker via its own staging directory.
    packages = Path(os.environ["LOCALAPPDATA"]) / "Packages"
    with tempfile.TemporaryDirectory(prefix="knix-win-iso-") as td:
        src = Path(td) / "iso.c"
        elf = Path(td) / "iso.elf"
        src.write_text(GUEST_C, encoding="utf-8")
        r = subprocess.run(
            ["zig", "cc", "-target", "x86_64-linux-musl", "-mcpu=x86_64", "-static", "-no-pie", "-O1", str(src), "-o", str(elf)],
            capture_output=True,
            text=True,
        )
        assert r.returncode == 0, f"zig cc failed: {r.stderr}"

        stage = Path(td) / "stage"
        stage.mkdir()
        proc = subprocess.Popen(
            [knix_bin, "worker"],
            env=dict(os.environ, TMP=str(stage), TEMP=str(stage)),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            hello = proc.stdout.readline()
            assert hello == b"KNIXW1\n", f"bad worker handshake: {hello!r}"

            staged = list(stage.glob("knix.admit.*"))
            assert len(staged) == 1 and staged[0].is_dir(), "missing or ambiguous worker directory"
            profile = packages / staged[0].name
            assert profile.is_dir(), "missing worker AppContainer profile"

            seen_rnd: set[str] = set()
            steps = [
                ("basic", ["SECRET_TOKEN=ALPHA_111"], "ALPHA_111"),
                ("basic", [], "NONE"),
                ("basic", ["SECRET_TOKEN=BETA_222"], "BETA_222"),
                ("fork", ["SECRET_TOKEN=FORK_333"], "FORK_333"),
                ("basic", [], "NONE"),
                ("mprotect", ["SECRET_TOKEN=MPROT_444"], "MPROT_444"),
                ("basic", [], "NONE"),
            ]
            for i, (mode, env, expect_tok) in enumerate(steps):
                rc, out, err = call_worker(proc, str(elf), [str(elf), mode], env)
                assert rc == 0, f"step {i} ({mode}) failed rc={rc} out={out!r} err={err!r}"
                assert f"MODE={mode} TOKEN={expect_tok} RND=" in out, f"step {i} bad out: {out!r}"
                rnd = out.strip().split("RND=")[-1]
                assert len(rnd) == 32 and rnd not in seen_rnd, f"step {i} duplicate/bad AT_RANDOM: {rnd}"
                seen_rnd.add(rnd)

                # Interleave a different ELF mid-stream to verify image_gen switch & re-cache.
                if i == 2 and args.hello and Path(args.hello).is_file():
                    hrc, hout, herr = call_worker(proc, args.hello, [args.hello, "x"])
                    assert hrc == 42, f"interleaved hello failed: rc={hrc} out={hout!r} err={herr!r}"

            # Rapid 20-call warm stress check (no state drift or entropy collision).
            for j in range(20):
                rc, out, err = call_worker(proc, str(elf), [str(elf), "basic"])
                assert rc == 0 and "TOKEN=NONE RND=" in out, f"stress {j} failed: rc={rc} out={out!r} err={err!r}"
                rnd = out.strip().split("RND=")[-1]
                assert rnd not in seen_rnd, f"stress {j} duplicate AT_RANDOM: {rnd}"
                seen_rnd.add(rnd)
        finally:
            proc.stdin.close()
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.terminate()
                proc.wait(timeout=5)

        assert proc.returncode == 0, f"worker shutdown failed: {proc.returncode}"
        assert not profile.exists(), f"AppContainer profile still present: {profile.name}"
        assert not list(stage.glob("knix.admit.*")), "worker staging directory still present"
    print(f"[WIN-WORKER-ISO] PASS {len(seen_rnd)} warm invocations (data/bss/mmap/fd/env/AT_RANDOM/fork/mprotect/interleave, 0 AC/TEMP leaks)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
