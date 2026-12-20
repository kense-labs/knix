#!/usr/bin/env python3
"""Live E2E verification of POSIX socket semantics under `knix --net loopback`.

Verifies across Linux and Windows AppContainer:
  1. Non-blocking TCP connect() returns EINPROGRESS and reports ECONNREFUSED via SO_ERROR
  2. getsockopt/setsockopt: SO_TYPE, TCP_NODELAY, SO_KEEPALIVE, optlen writeback
  3. accept4(SOCK_NONBLOCK|SOCK_CLOEXEC) populates peer sockaddr and enforces non-blocking recv (EAGAIN)
  4. UDP sendto/recvfrom populates src_addr & src_len accurately
"""
from __future__ import annotations

import argparse
import os
import platform
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

GUEST_C = r"""
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static void msleep(int ms) {
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}

int main(int argc, char **argv) {
    int unused_port = (argc > 1) ? atoi(argv[1]) : 1;

    /* 1. accept4(SOCK_NONBLOCK|SOCK_CLOEXEC) + peer sockaddr + non-blocking recv + sockopts */
    int lfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (lfd < 0) return 10;
    int one = 1;
    if (setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0) return 11;
    if (setsockopt(lfd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one)) != 0) return 12;
    if (setsockopt(lfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) != 0) return 13;

    int val = 0; socklen_t vlen = sizeof(val);
    if (getsockopt(lfd, SOL_SOCKET, SO_TYPE, &val, &vlen) != 0 || val != SOCK_STREAM || vlen != 4) return 14;
    val = 0; vlen = sizeof(val);
    if (getsockopt(lfd, IPPROTO_TCP, TCP_NODELAY, &val, &vlen) != 0 || val == 0 || vlen != 4) return 15;
    val = 0; vlen = sizeof(val);
    if (getsockopt(lfd, SOL_SOCKET, SO_KEEPALIVE, &val, &vlen) != 0 || val == 0 || vlen != 4) return 16;

    struct sockaddr_in lsa;
    memset(&lsa, 0, sizeof(lsa));
    lsa.sin_family = AF_INET;
    lsa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    lsa.sin_port = 0;
    if (bind(lfd, (struct sockaddr *)&lsa, sizeof(lsa)) != 0) return 17;
    socklen_t llen = sizeof(lsa);
    if (getsockname(lfd, (struct sockaddr *)&lsa, &llen) != 0 || lsa.sin_port == 0) return 18;
    if (listen(lfd, 4) != 0) return 19;

    int cfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (cfd < 0) return 20;
    int crc = connect(cfd, (struct sockaddr *)&lsa, sizeof(lsa));
    if (crc != 0 && errno != EINPROGRESS) return 21;

    struct sockaddr_in peer;
    memset(&peer, 0, sizeof(peer));
    socklen_t plen = sizeof(peer);
    int afd = -1;
    for (int i = 0; i < 100; i++) {
        afd = accept4(lfd, (struct sockaddr *)&peer, &plen, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (afd >= 0) break;
        if (errno != EAGAIN && errno != EWOULDBLOCK) return 22;
        msleep(10);
    }
    if (afd < 0) return 23;
    if (plen != sizeof(struct sockaddr_in) || peer.sin_family != AF_INET ||
        peer.sin_addr.s_addr != htonl(INADDR_LOOPBACK) || peer.sin_port == 0) {
        return 24;
    }
    /* Accepted socket must be non-blocking: immediate recv with no data -> EAGAIN */
    char buf[16];
    ssize_t r0 = recv(afd, buf, sizeof(buf), 0);
    if (r0 != -1 || (errno != EAGAIN && errno != EWOULDBLOCK)) return 25;

    /* 1b. poll() on idle accepted socket MUST time out (0), proving no false-positive POLLIN busy-spin */
    struct pollfd pfd = { .fd = afd, .events = POLLIN, .revents = 0 };
    if (poll(&pfd, 1, 40) != 0) return 50;

    if (send(cfd, "PING", 4, 0) != 4) return 26;
    /* poll() MUST now observe POLLIN on afd */
    pfd.revents = 0;
    if (poll(&pfd, 1, 500) != 1 || !(pfd.revents & POLLIN)) return 51;

    ssize_t r1 = -1;
    for (int i = 0; i < 100; i++) {
        r1 = recv(afd, buf, sizeof(buf), 0);
        if (r1 > 0) break;
        msleep(10);
    }
    if (r1 != 4 || memcmp(buf, "PING", 4) != 0) return 27;

    /* 1c. epoll_wait() on connected socket: idle=0, peer write -> EPOLLIN, peer close -> EPOLLIN|EPOLLHUP */
    int ep = epoll_create1(EPOLL_CLOEXEC);
    if (ep < 0) return 52;
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.fd = afd;
    if (epoll_ctl(ep, EPOLL_CTL_ADD, afd, &ev) != 0) return 53;
    struct epoll_event out_ev[2];
    if (epoll_wait(ep, out_ev, 2, 40) != 0) return 54;
    if (send(cfd, "EP", 2, 0) != 2) return 55;
    int en = epoll_wait(ep, out_ev, 2, 500);
    if (en != 1 || out_ev[0].data.fd != afd || !(out_ev[0].events & EPOLLIN)) return 56;
    if (recv(afd, buf, sizeof(buf), 0) != 2 || memcmp(buf, "EP", 2) != 0) return 57;
    int serr = -1; socklen_t slen = sizeof(serr);
    if (getsockopt(cfd, SOL_SOCKET, SO_ERROR, &serr, &slen) != 0 || serr != 0) return 28;
    /* Close client -> epoll_wait MUST observe peer EOF/HUP */
    close(cfd);
    en = epoll_wait(ep, out_ev, 2, 500);
    if (en != 1 || !(out_ev[0].events & (EPOLLIN | EPOLLHUP | EPOLLRDHUP))) return 58;
    close(ep);
    close(afd); close(lfd);

    /* 2. UDP sendto/recvfrom with src_addr & src_len */
    int u1 = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    int u2 = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    if (u1 < 0 || u2 < 0) return 30;
    val = 0; vlen = sizeof(val);
    if (getsockopt(u1, SOL_SOCKET, SO_TYPE, &val, &vlen) != 0 || val != SOCK_DGRAM) return 31;

    struct sockaddr_in sa1, sa2;
    memset(&sa1, 0, sizeof(sa1)); sa1.sin_family = AF_INET; sa1.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    memset(&sa2, 0, sizeof(sa2)); sa2.sin_family = AF_INET; sa2.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(u1, (struct sockaddr *)&sa1, sizeof(sa1)) != 0) return 32;
    if (bind(u2, (struct sockaddr *)&sa2, sizeof(sa2)) != 0) return 33;
    socklen_t l1 = sizeof(sa1), l2 = sizeof(sa2);
    if (getsockname(u1, (struct sockaddr *)&sa1, &l1) != 0 || getsockname(u2, (struct sockaddr *)&sa2, &l2) != 0) return 34;

    if (sendto(u2, "UDP_OK", 6, 0, (struct sockaddr *)&sa1, sizeof(sa1)) != 6) return 35;
    struct sockaddr_in src;
    memset(&src, 0, sizeof(src));
    socklen_t srclen = sizeof(src);
    ssize_t ur = -1;
    for (int i = 0; i < 100; i++) {
        ur = recvfrom(u1, buf, sizeof(buf), 0, (struct sockaddr *)&src, &srclen);
        if (ur > 0) break;
        if (errno != EAGAIN && errno != EWOULDBLOCK) return 36;
        msleep(10);
    }
    if (ur != 6 || memcmp(buf, "UDP_OK", 6) != 0) return 37;
    if (srclen != sizeof(struct sockaddr_in) || src.sin_family != AF_INET ||
        src.sin_addr.s_addr != htonl(INADDR_LOOPBACK) || src.sin_port != sa2.sin_port) {
        return 38;
    }
    close(u1); close(u2);

    /* 3. Non-blocking TCP connect() to closed port -> EINPROGRESS + SO_ERROR == ECONNREFUSED */
    int rfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (rfd < 0) return 40;
    struct sockaddr_in dead;
    memset(&dead, 0, sizeof(dead));
    dead.sin_family = AF_INET;
    dead.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    dead.sin_port = htons((uint16_t)unused_port);
    int drc = connect(rfd, (struct sockaddr *)&dead, sizeof(dead));
    if (drc == 0) return 41;
    if (errno != EINPROGRESS && errno != ECONNREFUSED) return 42;
    if (errno == EINPROGRESS) {
        int so_err = 0;
        for (int i = 0; i < 200; i++) {
            socklen_t elen = sizeof(so_err);
            if (getsockopt(rfd, SOL_SOCKET, SO_ERROR, &so_err, &elen) != 0) return 43;
            if (so_err != 0) break;
            msleep(20);
        }
        if (so_err != ECONNREFUSED) {
            fprintf(stderr, "SO_ERROR got %d expected %d\n", so_err, ECONNREFUSED);
            return 44;
        }
    }
    close(rfd);
    puts("NET_POSIX_E2E_OK");
    return 0;
}
"""


def pick_unused_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def compile_guest(c_path: Path, elf_path: Path) -> None:
    arch = platform.machine().lower()
    zig = shutil.which("zig")
    if sys.platform == "win32" or (sys.platform == "darwin" and zig):
        target = "aarch64-linux-musl" if arch in ("arm64", "aarch64") else "x86_64-linux-musl"
        assert zig, "zig is required to cross-compile guest ELF on Windows/macOS"
        cmd = [zig, "cc", "-target", target, "-static", "-no-pie", "-O2", str(c_path), "-o", str(elf_path)]
    else:
        cc = shutil.which("gcc") or shutil.which("cc")
        assert cc, "gcc/cc required on Linux"
        cmd = [cc, "-static", "-no-pie", "-O2", str(c_path), "-o", str(elf_path)]
    subprocess.run(cmd, check=True)


def main() -> int:
    ap = argparse.ArgumentParser(description="knix POSIX socket semantics E2E")
    ap.add_argument("--knix", default=str(Path(__file__).resolve().parents[1] / "build" / "knix"))
    args = ap.parse_args()
    knix_bin = str(Path(args.knix).resolve())
    assert Path(knix_bin).is_file(), f"knix not found: {knix_bin}"

    with tempfile.TemporaryDirectory(prefix="knix-net-posix-") as td:
        tmp = Path(td)
        c_path = tmp / "guest.c"
        elf_path = tmp / "guest.elf"
        c_path.write_text(GUEST_C, encoding="utf-8")
        compile_guest(c_path, elf_path)
        unused_port = pick_unused_port()
        r = subprocess.run(
            [knix_bin, "run", "--net", "loopback", "--timeout", "10000", "--", str(elf_path), str(unused_port)],
            capture_output=True,
            text=True,
            timeout=15.0,
        )
        if r.returncode != 0 or "NET_POSIX_E2E_OK" not in r.stdout:
            sys.stderr.write(f"FAIL rc={r.returncode}\nstdout={r.stdout}\nstderr={r.stderr}\n")
            return 1
        print("[NET-POSIX-E2E] PASS accept4(SOCK_NONBLOCK)+peer, poll/epoll_wait(WSAPoll idle+read+HUP), SO_TYPE/TCP_NODELAY/SO_KEEPALIVE, UDP recvfrom src_addr, nonblock connect EINPROGRESS+SO_ERROR")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
