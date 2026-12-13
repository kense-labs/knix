#!/usr/bin/env python3
"""Real-hardware cross-platform E2E suite for zero-HV knix on Linux ARM64 (orb) & Windows 11 x64 (4090)."""

import os, socket, statistics, struct, subprocess, sys, tempfile, threading, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

LINUX_GUEST_C = r'''
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static int send_agent(int fd, unsigned char op) {
    unsigned char req[5] = {0, 0, 0, 1, op};
    if (write(fd, req, 5) != 5) return -1;
    unsigned char hdr[4];
    if (read(fd, hdr, 4) != 4) return -2;
    unsigned int len = ((unsigned int)hdr[0]<<24)|((unsigned int)hdr[1]<<16)|((unsigned int)hdr[2]<<8)|hdr[3];
    if (len < 1 || len > 1024) return -3;
    unsigned char body[1024];
    if (read(fd, body, len) != (ssize_t)len) return -4;
    return body[0];
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "noop";
    if (strcmp(mode, "noop") == 0) {
        return 0;
    }
    if (strcmp(mode, "fs") == 0) {
        int fd = open("/work/hello.txt", O_CREAT | O_RDWR | O_TRUNC, 0644);
        if (fd < 0) { fprintf(stderr, "open /work failed errno=%d\n", errno); return 10; }
        const char *msg = "knix-zero-hv-ok";
        if (write(fd, msg, strlen(msg)) != (ssize_t)strlen(msg)) return 11;
        lseek(fd, 0, SEEK_SET);
        char buf[64] = {0};
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n != (ssize_t)strlen(msg) || strcmp(buf, msg) != 0) return 12;
        if (argc > 2) {
            int fd2 = open(argv[2], O_CREAT | O_RDWR | O_TRUNC, 0644);
            if (fd2 < 0) { fprintf(stderr, "open extra rw-dir failed errno=%d\n", errno); return 13; }
            write(fd2, "extra", 5);
            close(fd2);
        }
        printf("FS_OK\n");
        return 0;
    }
    if (strcmp(mode, "net_offline") == 0) {
        int s = socket(AF_INET, SOCK_STREAM, 0);
        if (s >= 0) { close(s); return 20; }
        printf("OFFLINE_BLOCKED errno=%d\n", errno);
        return 0;
    }
    if (strcmp(mode, "net_loopback") == 0) {
        int port = atoi(argv[2]);
        int s = socket(AF_INET, SOCK_STREAM, 0);
        if (s < 0) { fprintf(stderr, "socket failed errno=%d\n", errno); return 21; }
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_port = htons((uint16_t)port);
        inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
        if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
            fprintf(stderr, "loopback connect failed errno=%d\n", errno);
            return 22;
        }
        write(s, "PING", 4);
        char buf[16] = {0};
        ssize_t n = read(s, buf, 4);
        close(s);
        if (n != 4 || memcmp(buf, "PING", 4) != 0) return 23;
        /* Public IP must fail in loopback mode */
        int s2 = socket(AF_INET, SOCK_STREAM, 0);
        sa.sin_port = htons(80);
        inet_pton(AF_INET, "1.1.1.1", &sa.sin_addr);
        if (connect(s2, (struct sockaddr *)&sa, sizeof(sa)) == 0) return 24;
        close(s2);
        printf("LOOPBACK_OK\n");
        return 0;
    }
    if (strcmp(mode, "net_block_private") == 0) {
        const char *ips[] = {"10.0.0.1", "169.254.169.254", "192.168.1.1", "172.16.0.1"};
        for (int i = 0; i < 4; i++) {
            int s = socket(AF_INET, SOCK_STREAM, 0);
            if (s < 0) return 30;
            struct sockaddr_in sa;
            memset(&sa, 0, sizeof(sa));
            sa.sin_family = AF_INET;
            sa.sin_port = htons(80);
            inet_pton(AF_INET, ips[i], &sa.sin_addr);
            if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) == 0 || errno != EPERM) {
                fprintf(stderr, "IPv4 %s expected EPERM got errno=%d\n", ips[i], errno);
                return 31 + i;
            }
            close(s);
        }
        int s6 = socket(AF_INET6, SOCK_STREAM, 0);
        if (s6 < 0) return 35;
        struct sockaddr_in6 sa6;
        memset(&sa6, 0, sizeof(sa6));
        sa6.sin6_family = AF_INET6;
        sa6.sin6_port = htons(80);
        unsigned char mapped[16] = {0,0,0,0,0,0,0,0,0,0,0xff,0xff,10,0,0,1};
        memcpy(&sa6.sin6_addr, mapped, 16);
        if (connect(s6, (struct sockaddr *)&sa6, sizeof(sa6)) == 0 || errno != EPERM) {
            fprintf(stderr, "IPv6 ::ffff:10.0.0.1 expected EPERM got errno=%d\n", errno);
            return 36;
        }
        close(s6);
        printf("BLOCK_PRIVATE_OK\n");
        return 0;
    }
    if (strcmp(mode, "ssh_agent") == 0) {
        const char *expect_live = argc > 2 ? argv[2] : "1";
        int s = socket(AF_UNIX, SOCK_STREAM, 0);
        if (s < 0) return 40;
        struct sockaddr_un su;
        memset(&su, 0, sizeof(su));
        su.sun_family = AF_UNIX;
        strcpy(su.sun_path, "/run/krun-agent/ssh-agent.sock");
        int rc = connect(s, (struct sockaddr *)&su, sizeof(su));
        if (strcmp(expect_live, "0") == 0) {
            close(s);
            if (rc == 0) return 41;
            printf("SSH_OFFLINE_BLOCKED\n");
            return 0;
        }
        if (rc != 0) { fprintf(stderr, "ssh connect failed errno=%d\n", errno); return 42; }
        /* Blocked mutating opcodes MUST return SSH_AGENT_FAILURE (5) without touching host */
        unsigned char bad_ops[] = {17, 18, 19, 25};
        for (int i = 0; i < 4; i++) {
            int r = send_agent(s, bad_ops[i]);
            if (r != 5) { fprintf(stderr, "bad op %d returned %d\n", bad_ops[i], r); return 43 + i; }
        }
        if (strcmp(expect_live, "1") == 0) {
            int r11 = send_agent(s, 11);
            int r13 = send_agent(s, 13);
            if (r11 != 12 || r13 != 14) { fprintf(stderr, "LIST=%d SIGN=%d\n", r11, r13); return 48; }
        }
        close(s);
        printf("SSH_AGENT_OK\n");
        return 0;
    }
    return 99;
}
'''


def run_cmd(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def test_linux_arm64_orb():
    print("=== [Linux ARM64 @ orb] Zero-HV knix E2E ===")
    out_dir = ROOT / "build" / "e2e-linux-arm64"
    out_dir.mkdir(parents=True, exist_ok=True)
    src = out_dir / "guest.c"
    elf = out_dir / "guest-aarch64.elf"
    src.write_text(LINUX_GUEST_C)
    r = run_cmd(["zig", "cc", "-target", "aarch64-linux-musl", "-static", "-O2", str(src), "-o", str(elf)])
    assert r.returncode == 0, f"zig cc arm64 failed: {r.stderr}"

    # Run test driver directly on orb so loopback TCP + Unix SSH agent mock are local to orb
    driver = r'''
import os, socket, statistics, struct, subprocess, tempfile, threading, time
from pathlib import Path

KNIX = "/Volumes/GXF-Q-8T/kense/knix/build/linux-arm64/knix"
ELF = "/Volumes/GXF-Q-8T/kense/knix/build/e2e-linux-arm64/guest-aarch64.elf"

def run(args):
    return subprocess.run([KNIX, "run"] + args + ["--", ELF], capture_output=True, text=True)

def run_m(args, gargs):
    return subprocess.run([KNIX, "run"] + args + ["--", ELF] + gargs, capture_output=True, text=True)

with tempfile.TemporaryDirectory() as td:
    ws = os.path.join(td, "ws")
    extra = os.path.join(td, "extra")
    os.makedirs(ws); os.makedirs(extra)

    # 1. FS + --rw + --rw-dir
    r = run_m(["--rw", ws, "--rw-dir", "/extra", extra], ["fs", "/extra/ok.txt"])
    assert r.returncode == 0 and "FS_OK" in r.stdout, f"fs failed: {r.returncode} {r.stdout} {r.stderr}"
    assert Path(ws, "hello.txt").read_text() == "knix-zero-hv-ok"
    assert Path(extra, "ok.txt").read_text() == "extra"
    print("[T-LIN-01] PASS --rw + --rw-dir read/write")

    # 2. Offline default
    r = run_m(["--net", "offline"], ["net_offline"])
    assert r.returncode == 0 and "OFFLINE_BLOCKED" in r.stdout, f"offline failed: {r.returncode} {r.stdout} {r.stderr}"
    print("[T-LIN-02] PASS --net offline fail-closed")

    # 3. Loopback TCP echo + external blocked
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]
    def echo_once():
        c, _ = srv.accept()
        d = c.recv(16)
        c.sendall(d)
        c.close()
    t = threading.Thread(target=echo_once, daemon=True)
    t.start()
    r = run_m(["--net", "loopback"], ["net_loopback", str(port)])
    t.join(timeout=3); srv.close()
    assert r.returncode == 0 and "LOOPBACK_OK" in r.stdout, f"loopback failed: {r.returncode} {r.stdout} {r.stderr}"
    print("[T-LIN-03] PASS --net loopback TCP echo + external blocked")

    # 4. Online --block-private IPv4 + IPv6 SSRF
    r = run_m(["--net", "online", "--block-private"], ["net_block_private"])
    assert r.returncode == 0 and "BLOCK_PRIVATE_OK" in r.stdout, f"block-private failed: {r.returncode} {r.stdout} {r.stderr}"
    print("[T-LIN-04] PASS --net online --block-private IPv4+IPv6 SSRF blocked")

    # 5. Fail-closed SSH Agent
    sock_path = os.path.join(td, "agent.sock")
    asrv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    asrv.bind(sock_path)
    asrv.listen(4)
    seen_ops = []
    stop = threading.Event()
    def agent_loop():
        asrv.settimeout(0.2)
        while not stop.is_set():
            try:
                c, _ = asrv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            while True:
                h = c.recv(4)
                if len(h) < 4: break
                n = struct.unpack(">I", h)[0]
                b = c.recv(n)
                op = b[0]
                seen_ops.append(op)
                resp_op = 12 if op == 11 else (14 if op == 13 else 5)
                c.sendall(struct.pack(">IB", 1, resp_op))
            c.close()
    at = threading.Thread(target=agent_loop, daemon=True)
    at.start()
    r = run_m(["--net", "online", "--ssh-agent", sock_path], ["ssh_agent", "1"])
    stop.set(); asrv.close(); at.join(timeout=2)
    assert r.returncode == 0 and "SSH_AGENT_OK" in r.stdout, f"ssh-agent failed: {r.returncode} {r.stdout} {r.stderr}"
    assert seen_ops == [11, 13], f"host saw forbidden ops: {seen_ops}"

    # Offline must block ssh-agent even if flag passed
    r2 = run_m(["--net", "offline", "--ssh-agent", sock_path], ["ssh_agent", "0"])
    assert r2.returncode == 0 and "SSH_OFFLINE_BLOCKED" in r2.stdout, f"ssh offline failed: {r2.returncode} {r2.stdout} {r2.stderr}"
    print(f"[T-LIN-05] PASS fail-closed SSH Agent (host ops={seen_ops}, 4 mutating ops blocked, offline isolated)")

    # 6. Cold boot perf (30 runs)
    times = []
    for _ in range(30):
        t0 = time.perf_counter()
        rr = run_m([], ["noop"])
        assert rr.returncode == 0
        times.append((time.perf_counter() - t0) * 1000.0)
    times.sort()
    print(f"[T-LIN-06] PERF cold_boot_p50={statistics.median(times):.2f}ms p99={times[int(len(times)*0.99)]:.2f}ms")
print("ALL_LINUX_ARM64_E2E_PASSED")
'''
    r = run_cmd(["ssh", "orb", "python3", "-"], input=driver, timeout=90)
    print(r.stdout.strip())
    if r.returncode != 0:
        print(r.stderr, file=sys.stderr)
        sys.exit(1)


def test_windows_x64_4090():
    print("=== [Windows 11 x64 @ 4090] Zero-HV knix.exe E2E ===")
    out_dir = ROOT / "build" / "e2e-win-x64"
    out_dir.mkdir(parents=True, exist_ok=True)
    src = out_dir / "guest.c"
    elf = out_dir / "guest-x86_64.elf"
    src.write_text(LINUX_GUEST_C)
    r = run_cmd(["zig", "cc", "-target", "x86_64-linux-musl", "-mcpu=x86_64", "-static", "-no-pie", "-O1", str(src), "-o", str(elf)])
    assert r.returncode == 0, f"zig cc x86_64 failed: {r.stderr}"

    win_knix = ROOT / "build" / "windows-x64" / "knix.exe"
    assert win_knix.is_file(), "build/windows-x64/knix.exe missing"

    run_cmd(["ssh", "4090", "cmd /c if not exist C:\\knix-e2e mkdir C:\\knix-e2e"], check=True)
    run_cmd(["scp", "-q", str(win_knix), str(elf), "4090:C:/knix-e2e/"], check=True)

    win_driver = r'''
import json, os, socket, statistics, subprocess, tempfile, threading, time
from pathlib import Path

KNIX = r"C:\knix-e2e\knix.exe"
ELF = r"C:\knix-e2e\guest-x86_64.elf"

# 0. doctor --json
doc = subprocess.run([KNIX, "doctor", "--json"], capture_output=True, text=True)
assert doc.returncode == 0, f"doctor failed: {doc.stderr}"
info = json.loads(doc.stdout)
assert info["host"] == "windows" and info["execution"] is True
print(f"[T-WIN-00] PASS doctor: {info}")

def run_m(args, gargs):
    return subprocess.run([KNIX, "run"] + args + ["--", ELF] + gargs, capture_output=True, text=True)

with tempfile.TemporaryDirectory() as td:
    ws = os.path.join(td, "ws")
    os.makedirs(ws)
    # 1. FS + --rw
    r = run_m(["--rw", ws], ["fs"])
    assert r.returncode == 0 and "FS_OK" in r.stdout, f"fs failed: {r.returncode} {r.stdout} {r.stderr}"
    assert Path(ws, "hello.txt").read_text() == "knix-zero-hv-ok"
    print("[T-WIN-01] PASS AppContainer + --rw workspace read/write")

    # 2. Offline default
    r = run_m(["--net", "offline"], ["net_offline"])
    assert r.returncode == 0 and "OFFLINE_BLOCKED" in r.stdout, f"offline failed: {r.returncode} {r.stdout} {r.stderr}"
    print("[T-WIN-02] PASS --net offline fail-closed")

    # 3. Loopback TCP echo + external blocked
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]
    def echo_once():
        c, _ = srv.accept()
        d = c.recv(16)
        c.sendall(d)
        c.close()
    t = threading.Thread(target=echo_once, daemon=True)
    t.start()
    r = run_m(["--net", "loopback"], ["net_loopback", str(port)])
    t.join(timeout=5); srv.close()
    assert r.returncode == 0 and "LOOPBACK_OK" in r.stdout, f"loopback failed: {r.returncode} {r.stdout} {r.stderr}"
    print("[T-WIN-03] PASS --net loopback brokered Winsock TCP echo + external blocked")

    # 4. Online --block-private IPv4 + IPv6 SSRF
    r = run_m(["--net", "online", "--block-private"], ["net_block_private"])
    assert r.returncode == 0 and "BLOCK_PRIVATE_OK" in r.stdout, f"block-private failed: {r.returncode} {r.stdout} {r.stderr}"
    print("[T-WIN-04] PASS --net online --block-private IPv4+IPv6 SSRF blocked")

    # 5. Fail-closed SSH Agent (mutating ops blocked without touching pipe; offline isolated)
    r = run_m(["--net", "online", "--ssh-agent", r"\\.\pipe\knix-nonexistent-test"], ["ssh_agent", "2"])
    assert r.returncode == 0 and "SSH_AGENT_OK" in r.stdout, f"ssh-agent failed: {r.returncode} {r.stdout} {r.stderr}"
    r2 = run_m(["--net", "offline", "--ssh-agent", r"\\.\pipe\knix-nonexistent-test"], ["ssh_agent", "0"])
    assert r2.returncode == 0 and "SSH_OFFLINE_BLOCKED" in r2.stdout, f"ssh offline failed: {r2.returncode} {r2.stdout} {r2.stderr}"
    print("[T-WIN-05] PASS fail-closed SSH Agent (4 mutating ops -> SSH_AGENT_FAILURE=5, offline isolated)")

    # 6. Cold boot perf (10 runs)
    times = []
    for _ in range(10):
        t0 = time.perf_counter()
        rr = run_m([], ["noop"])
        assert rr.returncode == 0
        times.append((time.perf_counter() - t0) * 1000.0)
    times.sort()
    print(f"[T-WIN-06] PERF cold_boot_p50={statistics.median(times):.2f}ms p99={times[-1]:.2f}ms")
print("ALL_WINDOWS_X64_E2E_PASSED")
'''
    win_py = out_dir / "win_driver.py"
    win_py.write_text(win_driver)
    run_cmd(["scp", "-q", str(win_py), "4090:C:/knix-e2e/win_driver.py"], check=True)
    r = run_cmd(["ssh", "4090", "python C:\\knix-e2e\\win_driver.py"], timeout=120)
    print(r.stdout.strip())
    if r.returncode != 0:
        print(r.stderr, file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    targets = sys.argv[1:] or ["linux-arm64", "windows-x64"]
    if "linux-arm64" in targets:
        test_linux_arm64_orb()
    if "windows-x64" in targets:
        test_windows_x64_4090()
    print("ALL_CROSS_PLATFORM_KNIX_E2E_PASSED")
