#!/usr/bin/env python3
"""End-to-end verification and performance benchmark for macOS ARM64 zero-HV Knix execution."""

from __future__ import annotations

import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KNIX = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "build" / "knix"
ZIG = shutil.which("zig") or "/opt/homebrew/bin/zig"


def compile_c(src: str, out: Path, extra: list[str] | None = None) -> Path:
    cfile = out.with_suffix(".c")
    cfile.write_text(src)
    cmd = [ZIG, "cc", "-target", "aarch64-linux-musl", "-fPIE", "-pie", "-O2", str(cfile), "-o", str(out)]
    if extra:
        cmd.extend(extra)
    subprocess.run(cmd, check=True)
    return out


def compile_asm(src_path: Path, out: Path, defs: list[str] | None = None) -> Path:
    cmd = [ZIG, "cc", "-target", "aarch64-linux-musl", "-nostdlib", "-static", "-no-pie", "-Wl,-e,_start", str(src_path), "-o", str(out)]
    if defs:
        cmd.extend(defs)
    subprocess.run(cmd, check=True)
    return out


def run_knix(args: list[str], timeout: float = 20.0) -> tuple[float, subprocess.CompletedProcess[bytes]]:
    t0 = time.perf_counter()
    res = subprocess.run([str(KNIX), *args], capture_output=True, timeout=timeout)
    return (time.perf_counter() - t0) * 1000.0, res


def main() -> None:
    assert sys.platform == "darwin" and os.uname().machine == "arm64", "macOS arm64 only"
    assert KNIX.is_file(), f"missing knix binary: {KNIX}"
    assert Path(ZIG).is_file(), f"missing zig: {ZIG}"

    with tempfile.TemporaryDirectory(prefix="knix-darwin-e2e-") as td:
        tmp = Path(td)
        ws = tmp / "ws"
        ws.mkdir()
        rodir = tmp / "ro"
        rodir.mkdir()
        (rodir / "secret.txt").write_bytes(b"readonly-payload-12345")

        # T-MAC-01: Static AArch64 assembly fixture
        hello = compile_asm(ROOT / "tests/fixtures/hello_arm64.S", tmp / "hello.elf")
        inp = tmp / "input.txt"
        inp.write_bytes(b"abcdef")
        dt, r = run_knix(["run", "--ro", "/input", str(inp), "--", str(hello), "/input"])
        assert r.returncode == 42 and r.stdout == b"hello from knix on aarch64\n", r
        print(f"[T-MAC-01] PASS ({dt:.2f}ms) static AArch64 ELF + --ro + EFAULT + ENOSYS")

        # T-MAC-02: Full musl C static-pie ELF (TLS/errno, malloc/brk, uname, clock, getrandom, env, FS, fork+pipe)
        musl_prog = compile_c(r"""
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <sys/random.h>
#include <time.h>

int main(int argc, char **argv) {
    struct utsname u;
    if (uname(&u) != 0 || strcmp(u.sysname, "Linux") != 0 || strcmp(u.machine, "aarch64") != 0) return 10;

    // TLS + errno
    errno = 0;
    int bad = open("/etc/hosts", O_RDONLY);
    if (bad >= 0 || errno != ENOENT) return 11;

    // Heap allocation (brk/mmap)
    char *buf = malloc(128 * 1024);
    if (!buf) return 12;
    memset(buf, 0x5a, 128 * 1024);
    if (buf[0] != 0x5a || buf[128 * 1024 - 1] != 0x5a) return 13;
    free(buf);

    // Random + clock
    unsigned char rnd[16] = {0};
    if (getrandom(rnd, 16, 0) != 16) return 14;
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 15;

    // Env check
    const char *v = getenv("KNIX_TEST_ENV");
    if (!v || strcmp(v, "hello_k") != 0) return 16;

    // Read-only directory mount + write rejection
    int rfd = open("/ro/secret.txt", O_RDONLY);
    if (rfd < 0) return 17;
    char rb[64] = {0};
    ssize_t rn = read(rfd, rb, sizeof(rb));
    close(rfd);
    if (rn != 22 || memcmp(rb, "readonly-payload-12345", 22) != 0) return 18;
    int rw_bad = open("/ro/secret.txt", O_WRONLY);
    if (rw_bad >= 0 || errno != EROFS) return 19;

    // Writable workspace CRUD + readdir
    if (mkdir("/work/sub", 0755) != 0) return 20;
    int wfd = open("/work/sub/data.txt", O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (wfd < 0) return 21;
    if (write(wfd, "knix-arm64-ok", 13) != 13) return 22;
    if (lseek(wfd, 0, SEEK_SET) != 0) return 23;
    char wb[32] = {0};
    if (read(wfd, wb, 13) != 13 || memcmp(wb, "knix-arm64-ok", 13) != 0) return 24;
    close(wfd);
    if (rename("/work/sub/data.txt", "/work/sub/final.txt") != 0) return 25;
    DIR *d = opendir("/work/sub");
    if (!d) return 26;
    int saw = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, "final.txt") == 0) saw = 1;
    }
    closedir(d);
    if (!saw) return 27;

    // fork() + pipe() + waitpid() inside macOS Seatbelt!
    int pfd[2];
    if (pipe2(pfd,O_NONBLOCK) != 0) return 81;
    char byte;
    if (read(pfd[0],&byte,1)!=-1 || errno!=EAGAIN) return 82;
    close(pfd[0]); close(pfd[1]);
    if (pipe(pfd) != 0) return 28;
    int peer=dup(pfd[0]);
    if (peer<0 || fcntl(peer,F_SETFL,O_NONBLOCK)!=0) return 83;
    if (!(fcntl(pfd[0],F_GETFL)&O_NONBLOCK) || (fcntl(pfd[1],F_GETFL)&O_NONBLOCK)) return 84;
    if (read(pfd[0],&byte,1)!=-1 || errno!=EAGAIN) return 85;
    if (fcntl(pfd[0],F_SETFL,0)!=0 || (fcntl(peer,F_GETFL)&O_NONBLOCK)) return 86;
    close(peer);
    pid_t pid = fork();
    if (pid < 0) return 29;
    if (pid == 0) {
        close(pfd[0]);
        const char *msg = "from-child-cow";
        if (write(pfd[1], msg, 14) != 14) _exit(77);
        close(pfd[1]);
        _exit(33);
    }
    close(pfd[1]);
    char cb[32] = {0};
    ssize_t cn = read(pfd[0], cb, 14);
    close(pfd[0]);
    int status = 0;
    if (waitpid(pid, &status, 0) != pid) return 30;
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 33) return 31;
    if (cn != 14 || memcmp(cb, "from-child-cow", 14) != 0) return 32;

    printf("MUSL_FULL_OK %s %s %s\n", u.sysname, u.machine, cb);
    return 0;
}
""", tmp / "musl_full.elf")

        dt, r = run_knix([
            "run", "--ro-dir", "/ro", str(rodir), "--rw-exclusive", str(ws),
            "--env", "KNIX_TEST_ENV=hello_k", "--cwd", "/work",
            "--", str(musl_prog),
        ])
        assert r.returncode == 0 and b"MUSL_FULL_OK Linux aarch64 from-child-cow" in r.stdout, r
        assert (ws / "sub" / "final.txt").read_bytes() == b"knix-arm64-ok"
        print(f"[T-MAC-02/03/04] PASS ({dt:.2f}ms) musl static-pie C + TLS + RO/RW-exclusive + getdents64 + fork/pipe/waitpid")

        # T-MAC-05: Network modes (offline / loopback / online + --block-private SSRF)
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv_port = srv.getsockname()[1]
        srv.listen(4)

        def echo_loop() -> None:
            while True:
                try:
                    c, _ = srv.accept()
                except OSError:
                    break
                with c:
                    data = c.recv(4096)
                    if data:
                        c.sendall(b"ECHO:" + data)

        th = threading.Thread(target=echo_loop, daemon=True)
        th.start()

        net_prog = compile_c(r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>

int main(int argc, char **argv) {
    const char *mode = argv[1];
    int port = atoi(argv[2]);
    if (strcmp(mode, "offline") == 0) {
        int s = socket(AF_INET, SOCK_STREAM, 0);
        if (s >= 0 || errno != EAFNOSUPPORT) return 10;
        printf("OFFLINE_DENIED_OK\n");
        return 0;
    }
    if (strcmp(mode, "loopback") == 0) {
        int s = socket(AF_INET, SOCK_STREAM, 0);
        if (s < 0) return 20;
        struct sockaddr_in ext = {0};
        ext.sin_family = AF_INET;
        ext.sin_port = htons(80);
        inet_pton(AF_INET, "1.1.1.1", &ext.sin_addr);
        if (connect(s, (struct sockaddr *)&ext, sizeof(ext)) == 0 || errno != ENETUNREACH) return 21;
        close(s);

        int c = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in lo = {0};
        lo.sin_family = AF_INET;
        lo.sin_port = htons(port);
        inet_pton(AF_INET, "127.0.0.1", &lo.sin_addr);
        if (connect(c, (struct sockaddr *)&lo, sizeof(lo)) != 0) return 22;
        if (write(c, "ping", 4) != 4) return 23;
        char b[32] = {0};
        if (read(c, b, 9) != 9 || memcmp(b, "ECHO:ping", 9) != 0) return 24;
        close(c);
        printf("LOOPBACK_OK\n");
        return 0;
    }
    if (strcmp(mode, "block_private") == 0) {
        const char *privs[] = {"10.0.0.1", "192.168.1.1", "169.254.169.254", "172.16.0.1"};
        for (int i = 0; i < 4; i++) {
            int s = socket(AF_INET, SOCK_STREAM, 0);
            struct sockaddr_in a = {0};
            a.sin_family = AF_INET;
            a.sin_port = htons(80);
            inet_pton(AF_INET, privs[i], &a.sin_addr);
            if (connect(s, (struct sockaddr *)&a, sizeof(a)) == 0 || errno != EPERM) return 30 + i;
            close(s);
        }
        int s6 = socket(AF_INET6, SOCK_STREAM, 0);
        struct sockaddr_in6 a6 = {0};
        a6.sin6_family = AF_INET6;
        a6.sin6_port = htons(80);
        inet_pton(AF_INET6, "fd00::1", &a6.sin6_addr);
        if (connect(s6, (struct sockaddr *)&a6, sizeof(a6)) == 0 || errno != EPERM) return 35;
        close(s6);
        printf("BLOCK_PRIVATE_OK\n");
        return 0;
    }
    return 99;
}
""", tmp / "net_test.elf")

        for mode, extra, expect in [
            ("offline", ["--net", "offline"], b"OFFLINE_DENIED_OK"),
            ("loopback", ["--net", "loopback"], b"LOOPBACK_OK"),
            ("block_private", ["--net", "online", "--block-private"], b"BLOCK_PRIVATE_OK"),
        ]:
            dt, r = run_knix(["run", *extra, "--", str(net_prog), mode, str(srv_port)])
            assert r.returncode == 0 and expect in r.stdout, (mode, r)
        srv.close()
        print("[T-MAC-05] PASS network modes (offline / loopback / online --block-private IPv4+IPv6 SSRF)")

        # T-MAC-06: Fail-closed SSH Agent forwarding over /run/krun-agent/ssh-agent.sock
        sock_path = Path(tempfile.gettempdir()) / f"knix-ssh-{os.getpid()}.sock"
        if sock_path.exists():
            sock_path.unlink()
        agent_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        agent_srv.bind(str(sock_path))
        agent_srv.listen(4)
        agent_seen: list[int] = []

        def agent_loop() -> None:
            while True:
                try:
                    c, _ = agent_srv.accept()
                except OSError:
                    break
                with c:
                    while True:
                        hdr = c.recv(4)
                        if len(hdr) < 4:
                            break
                        n = struct.unpack(">I", hdr)[0]
                        body = b""
                        while len(body) < n:
                            chunk = c.recv(n - len(body))
                            if not chunk:
                                break
                            body += chunk
                        if not body:
                            break
                        op = body[0]
                        agent_seen.append(op)
                        if op == 11:  # REQUEST_IDENTITIES -> IDENTITIES_ANSWER(12) + 0 keys
                            resp = bytes([12, 0, 0, 0, 0])
                        elif op == 13:  # SIGN_REQUEST -> SIGN_RESPONSE(14) + "ok"
                            resp = bytes([14, 0, 0, 0, 2]) + b"ok"
                        else:
                            resp = bytes([6])  # should NEVER be reached!
                        c.sendall(struct.pack(">I", len(resp)) + resp)

        threading.Thread(target=agent_loop, daemon=True).start()

        ssh_prog = compile_c(r"""
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>

static int rpc(int fd, unsigned char op, unsigned char *out, int cap) {
    unsigned char req[5] = {0, 0, 0, 1, op};
    if (write(fd, req, 5) != 5) return -1;
    unsigned char hdr[4];
    if (read(fd, hdr, 4) != 4) return -2;
    unsigned int n = ((unsigned int)hdr[0] << 24) | ((unsigned int)hdr[1] << 16) |
                     ((unsigned int)hdr[2] << 8) | hdr[3];
    if (n == 0 || (int)n > cap) return -3;
    if (read(fd, out, n) != (ssize_t)n) return -4;
    return (int)n;
}

int main(int argc, char **argv) {
    int expect_avail = atoi(argv[1]);
    const char *envp = getenv("SSH_AUTH_SOCK");
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un un = {0};
    un.sun_family = AF_UNIX;
    strcpy(un.sun_path, "/run/krun-agent/ssh-agent.sock");
    int rc = connect(s, (struct sockaddr *)&un, sizeof(un));
    if (!expect_avail) {
        if (rc == 0 || envp != NULL) return 10;
        printf("SSH_ISOLATED_OK\n");
        return 0;
    }
    if (rc != 0 || !envp || strcmp(envp, "/run/krun-agent/ssh-agent.sock") != 0) return 11;
    unsigned char resp[64];
    // 1. Mutating ops (ADD=17, REMOVE_ALL=19, LOCK=22, EXT=27) -> SSH_AGENT_FAILURE(5)
    unsigned char blocked[] = {17, 19, 22, 27};
    for (int i = 0; i < 4; i++) {
        int n = rpc(s, blocked[i], resp, sizeof(resp));
        if (n != 1 || resp[0] != 5) return 20 + i;
    }
    // 2. LIST(11) -> 12
    int n1 = rpc(s, 11, resp, sizeof(resp));
    if (n1 != 5 || resp[0] != 12) return 30;
    // 3. SIGN(13) -> 14
    int n2 = rpc(s, 13, resp, sizeof(resp));
    if (n2 != 7 || resp[0] != 14) return 31;
    close(s);
    printf("SSH_AGENT_FILTER_OK\n");
    return 0;
}
""", tmp / "ssh_test.elf")

        dt, r = run_knix(["run", "--net", "online", f"--ssh-agent={sock_path}", "--", str(ssh_prog), "1"])
        assert r.returncode == 0 and b"SSH_AGENT_FILTER_OK" in r.stdout, r
        assert agent_seen == [11, 13], f"host agent saw unexpected opcodes: {agent_seen}"
        dt2, r2 = run_knix(["run", "--net", "offline", f"--ssh-agent={sock_path}", "--", str(ssh_prog), "0"])
        assert r2.returncode == 0 and b"SSH_ISOLATED_OK" in r2.stdout, r2
        agent_srv.close()
        sock_path.unlink(missing_ok=True)
        print(f"[T-MAC-06] PASS ({dt:.2f}ms) fail-closed SSH Agent (LIST/SIGN forwarded, 4 mutating ops blocked with 0 host touches, offline isolated)")

        # T-MAC-07: Negative SFI check — ELF containing macOS raw SVC #0x80 MUST be rejected fail-closed!
        bad_asm = tmp / "bad_svc80.S"
        bad_asm.write_text(".text\n.global _start\n_start:\n    svc #0x80\n    ret\n")
        bad_elf = compile_asm(bad_asm, tmp / "bad_svc80.elf")
        dt, r = run_knix(["run", "--", str(bad_elf)])
        assert r.returncode == 126 and b"forbidden" in r.stderr, r
        print(f"[T-MAC-07] PASS ({dt:.2f}ms) AArch64 SFI rejected raw macOS SVC #0x80 before execution")

        # T-MAC-08: Performance benchmark (50x cold boot + 16 MiB workspace write/read throughput)
        times: list[float] = []
        for _ in range(50):
            dt, r = run_knix(["run", "--ro", "/input", str(inp), "--", str(hello), "/input"])
            assert r.returncode == 42
            times.append(dt)
        times.sort()
        p50 = times[25]
        p99 = times[49]

        io_prog = compile_c(r"""
#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>
#include <time.h>

static double now_s(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec * 1e-9;
}

int main(void) {
    const size_t CHUNK = 1024 * 1024;
    const int N = 16;
    char *buf = malloc(CHUNK);
    memset(buf, 0x42, CHUNK);
    double t0 = now_s();
    int fd = open("/work/bench.bin", O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (fd < 0) return 1;
    for (int i = 0; i < N; i++) {
        if (write(fd, buf, CHUNK) != (ssize_t)CHUNK) return 2;
    }
    double t1 = now_s();
    lseek(fd, 0, SEEK_SET);
    for (int i = 0; i < N; i++) {
        if (read(fd, buf, CHUNK) != (ssize_t)CHUNK) return 3;
    }
    double t2 = now_s();
    close(fd);
    printf("IO_MBPS write=%.1f read=%.1f\n", N / (t1 - t0), N / (t2 - t1));
    return 0;
}
""", tmp / "io_bench.elf")
        dt_io, r_io = run_knix(["run", "--rw", str(ws), "--", str(io_prog)])
        assert r_io.returncode == 0 and b"IO_MBPS" in r_io.stdout, r_io
        print(f"[T-MAC-08] PERF cold_boot_p50={p50:.2f}ms p99={p99:.2f}ms (vs krun HVF 132ms -> {132.0/p50:.1f}x faster!) | {r_io.stdout.decode().strip()}")
        print("ALL_DARWIN_E2E_PASSED")


if __name__ == "__main__":
    main()
