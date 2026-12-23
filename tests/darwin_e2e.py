#!/usr/bin/env python3
"""End-to-end verification and performance benchmark for macOS ARM64 zero-HV Knix execution."""

from __future__ import annotations

import errno
import os
import select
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

        pages = compile_c((ROOT / "tests/fixtures/code_pages_arm64.c").read_text(), tmp / "pages.elf")
        dt, r = run_knix(["run", "--rw-dir", "/ws", str(ws), "--", str(pages)])
        assert r.returncode == 0, r
        print(f"[T-MAC-PAGES] PASS ({dt:.2f}ms) split text, 160 live pages, partial remap and cleanup")

        small = compile_asm(ROOT / "tests/fixtures/wide_arm64.S", tmp / "small.elf", ["-DSMALL_IMAGE"])
        dt, r = run_knix(["run", "--", str(small)])
        assert r.returncode == 0, r
        print(f"[T-MAC-X18] PASS ({dt:.2f}ms) small ELF BR, BLR and RET through virtual x18")

        # Exercise file size and virtual span independently of the instruction count.
        wide = compile_asm(ROOT / "tests/fixtures/wide_arm64.S", tmp / "wide.elf")
        with wide.open("r+b") as stream:
            stream.truncate(65 * 1024 * 1024)
        _, inspected = run_knix(["inspect", "--json", str(wide)])
        assert inspected.returncode == 0 and b'"machine":183' in inspected.stdout, inspected
        dt, r = run_knix(["run", "--", str(wide)])
        assert r.returncode == 0, r
        print(f"[T-MAC-WIDE] PASS ({dt:.2f}ms) large ELF, FP-relative x18 spills with unaligned SP, carry chains, branches and ADR")

        # A sparse image puts code beyond the reach of either helper bank.
        # Keep the fixture small on disk and a relay region within range.
        layout = tmp / "relay.ld"
        layout.write_text("""PHDRS { data PT_LOAD FILEHDR PHDRS FLAGS(6); text PT_LOAD FLAGS(5); last PT_LOAD FLAGS(6); }
SECTIONS { . = 0x10400; .data : { *(.data*) } :data
 . = 0x78c0000; .text : { *(.text*) } :text
 . = 0x11000000; .bss : { *(.bss*) } :last }
""")
        relay = compile_asm(ROOT / "tests/fixtures/relay_arm64.S", tmp / "relay.elf",
                            [f"-Wl,-T,{layout}"])
        dt, r = run_knix(["run", "--net", "offline", "--", str(relay)])
        assert r.returncode == 0, r
        print(f"[T-MAC-RELAY] PASS ({dt:.2f}ms) distant TLS, ADRP, unrolled x18 arithmetic and conditional branches")

        # The main ELF and the ELF interpreter use the same loader path.
        layout = tmp / "loader-tail.ld"
        layout.write_text("""PHDRS { text PT_LOAD FILEHDR PHDRS FLAGS(5); }
SECTIONS { . = 0x10400; .text : { *(.text*) } :text
 .rodata : { *(.rodata*) } :text }
""")
        loader_tail = compile_asm(ROOT / "tests/fixtures/loader_tail_arm64.S", tmp / "loader-tail.elf",
                                  [f"-Wl,-T,{layout}"])
        dt, r = run_knix(["run", "--net", "offline", "--", str(loader_tail)])
        assert r.returncode == 0, r
        print(f"[T-MAC-LOADER-TAIL] PASS ({dt:.2f}ms) direct B/BL, original ADR and literal loads")

        # A library can share its first executable page with ELF metadata.
        # Relocating the fragment beyond ADR reach must preserve pointer identity.
        asm = tmp / "fragment.S"
        asm.write_text(""".text
.global address
address:
 adr x18, label
 mov x0, x18
 ret
label:
 nop
head:
 add x0,x0,#1
 ret
reverse:
 b tail
 .org 0x3c00
 stp x29,x30,[sp,#-16]!
 bl head
 ldp x29,x30,[sp],#16
 b tail
 .org 0x7c00
tail:
 stp x29,x30,[sp,#-16]!
 bl head
 ldp x29,x30,[sp],#16
 b head
.section .rodata
 .space 2097152
""")
        layout = tmp / "fragment.ld"
        layout.write_text("""PHDRS { text PT_LOAD FILEHDR PHDRS FLAGS(5); }
SECTIONS { . = 0x400; .text : { *(.text*) } :text
 .rodata : { *(.rodata*) } :text }
""")
        subprocess.run([ZIG, "cc", "-target", "aarch64-linux-musl", "-nostdlib", "-shared",
                        f"-Wl,-T,{layout}", asm, "-o", ws / "fragment.so"], check=True)
        load = compile_c("""
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <stdint.h>
static unsigned *target(unsigned *pc) {
    return (unsigned *)((uintptr_t)pc + ((int32_t)(*pc<<6)>>4));
}
int main(void) {
    int fd = open("/ws/fragment.so", O_RDONLY);
    struct stat st;
    if (fd < 0 || fstat(fd, &st)) return 1;
    char *base = mmap(0, st.st_size, PROT_READ|PROT_EXEC, MAP_PRIVATE, fd, 0);
    if (base == MAP_FAILED) return 2;
    char *(*address)(void) = (void *)(base+0x400);
    if (address() != base+0x40c) return 3;
    int (*both)(int) = (void *)(base+0x4000);
    if (both(39) != 42) return 4;
    // A function call also works via the fault handler. Verify the actual
    // branch targets to distinguish direct linking from repeated faults.
    unsigned *code = (void *)(base+0x4000);
    if (code[1]>>26 != 0x25 || code[3]>>26 != 0x05) return 5;
    if ((int)(code[1]<<6)>>4 == 0x410-0x4004) return 6;
    if ((int)(code[3]<<6)>>4 == 0x8000-0x400c) return 7;
    // Both the ordinary page and the relocated final page must call
    // the same validated head copy, including a tail call without link.
    unsigned *head = target(code+1);
    unsigned *tail = target(code+3);
    if (tail[1]>>26 != 0x25 || tail[3]>>26 != 0x05) return 8;
    if (target(tail+1) != head || target(tail+3) != head) return 9;
    if (head[2]>>26 != 0x05 || target(head+2) != tail) return 10;
    int (*reverse)(int) = (void *)(base+0x418);
    if (reverse(40) != 42) return 11;
    return 0;
}
""", tmp / "fragment.elf")
        dt, r = run_knix(["run", "--ro-dir", "/ws", str(ws), "--", str(load)])
        assert r.returncode == 0, r
        (ws / "fragment.so").unlink()
        print(f"[T-MAC-ADR] PASS ({dt:.2f}ms) far ADR and bidirectional direct B/BL between library fragments")

        native = compile_c(r"""
#include <sys/syscall.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <pthread.h>
#include <poll.h>
#include <dirent.h>
#include <string.h>
#include <errno.h>

static int pair[2];
static _Thread_local volatile int local = 11;
static void *worker(void *p) {
    if (local != 11 || syscall(SYS_gettid) == getpid()) return (void *)1;
    if (prctl(PR_SET_NAME,"renderer",0,0,0)) return (void *)5;
    local = 99;
    struct pollfd f = {pair[1], POLLIN, 0};
    if (poll(&f, 1, 2000) != 1 || !(f.revents & POLLIN)) return (void *)2;
    char msg[8];
    if (read(pair[1], msg, 8) != 2 || memcmp(msg, "ab", 2)) return (void *)3;
    if (read(pair[1], msg, 8) != 1 || msg[0] != 'c') return (void *)4;
    return NULL;
}
int main(void) {
    uid_t u[3], g[3];
    if (syscall(SYS_getresuid, u, u+1, u+2) || syscall(SYS_getresgid, g, g+1, g+2)) return 11;
    for (int i=0; i<3; i++) if (u[i] != 1201 || g[i] != 1202) return 12;
    struct timeval tv;
    int zone[2] = {9,9};
    if (syscall(SYS_gettimeofday, &tv, zone) || tv.tv_sec <= 0 ||
        tv.tv_usec < 0 || tv.tv_usec >= 1000000 || zone[0] || zone[1]) return 1;
    if (syscall(SYS_gettimeofday, NULL, NULL)) return 2;
    if (syscall(SYS_gettimeofday, (void *)1, NULL) != -1 || errno != EFAULT) return 3;
    char exe[128];
    ssize_t n = readlink("/proc/self/exe", exe, sizeof exe);
    if (n != 13 || memcmp(exe, "/opt/test/app", 13)) return 4;
    DIR *d = opendir("/proc/self/fd");
    if (!d) return 5;
    int seen = 0;
    for (struct dirent *e; (e = readdir(d));) {
        if (!strcmp(e->d_name, "1")) seen++;
    }
    closedir(d);
    if (seen != 1) return 6;
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair)) return 7;
    if (prctl(PR_SET_NAME,"brave-background",0,0,0)) return 17;
    if (prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0) != 1 ||
        prctl(PR_SET_NO_NEW_PRIVS,0,0,0,0) != -1 || errno != EINVAL) return 18;
    if (prctl(PR_SET_SECCOMP,0,0,0,0) != -1 || errno != EINVAL) return 19;
    local = 55;
    pthread_t t;
    if (pthread_create(&t, NULL, worker, NULL)) return 8;
    if (write(pair[0], "ab", 2) != 2 || write(pair[0], "c", 1) != 1) return 9;
    void *ret;
    if (pthread_join(t, &ret) || ret || local != 55) return 10;
    char name[16];
    if (prctl(PR_GET_NAME,name,0,0,0) || strcmp(name,"brave-backgroun")) return 20;
    struct iovec v[2] = {{"a",1}, {"bc",2}};
    struct msghdr msg = {.msg_iov = v, .msg_iovlen = 2};
    if (sendmsg(pair[0], &msg, MSG_NOSIGNAL) != 3) return 13;
    char data[3];
    v[0] = (struct iovec){data,2};
    v[1] = (struct iovec){data+2,1};
    if (recvmsg(pair[1], &msg, 0) != 3 || memcmp(data, "abc", 3)) return 14;
    if (syscall(SYS_clone, 0x20000011, 0, 0, 0, 0) != -1 || errno != EPERM) return 15;
    if (syscall(SYS_setuid, 0) != -1 || errno != EPERM || getuid() != 1201) return 16;
    return 0;
}
""", rodir / "app", ["-pthread"])
        dt, r = run_knix(["run", "--uid", "1201", "--gid", "1202", "--ro-dir", "/opt/test", str(rodir), "--", str(native)])
        assert r.returncode == 0, r
        print(f"[T-MAC-THREAD] PASS ({dt:.2f}ms) gettimeofday, procfs, pthread TLS, join, poll and local messages")

        sleeper = compile_c((ROOT / "tests/fixtures/darwin_sleep.c").read_text(), tmp / "sleep.elf", ["-pthread"])
        dt, r = run_knix(["run", "--net", "offline", "--", str(sleeper)])
        assert r.returncode == 0, r
        print(f"[T-MAC-SLEEP] PASS ({dt:.2f}ms) sibling progress, invalid interval and absolute clock")

        events = compile_c((ROOT / "tests/fixtures/guest_events.c").read_text(), tmp / "events.elf")
        dt, r = run_knix(["run", "--net", "offline", "--", str(events)])
        assert r.returncode == 0 and b"PASS event loop" in r.stdout, r
        print(f"[T-MAC-EVENTS] PASS ({dt:.2f}ms) eventfd, epoll, pselect6, one-shot and thread wakeups")

        rounds = compile_c((ROOT / "tests/fixtures/poll_rounds.c").read_text(), tmp / "rounds.elf")
        dt, r = run_knix(["run", "--max-procs", "16", "--net", "offline", "--", str(rounds)])
        assert r.returncode == 0 and b"PASS poll rounds wakeups=108" in r.stdout, r
        print(f"[T-MAC-POLL] {r.stdout.decode().strip()}")

        shutdown = compile_c((ROOT / "tests/fixtures/darwin_shutdown.c").read_text(), tmp / "shutdown.elf")
        dt, r = run_knix(["run", "--net", "offline", "--", str(shutdown)])
        assert r.returncode == 0 and b"PASS Linux socketpair" in r.stdout, r
        print(f"[T-MAC-SHUTDOWN] PASS ({dt:.2f}ms) socketpair peer exit, queued data and EOF")

        proc_threads = compile_c((ROOT / "tests/fixtures/darwin_proc_threads.c").read_text(), tmp / "proc_threads.elf")
        dt, r = run_knix(["run", "--net", "offline", "--", str(proc_threads)])
        assert r.returncode == 0 and b"PASS live proc task" in r.stdout, r
        print(f"[T-MAC-TASK] PASS ({dt:.2f}ms) task directory and thread count across pthread create and join")

        topology = compile_c((ROOT / "tests/fixtures/darwin_resources.c").read_text(), tmp / "topology.elf")
        dt, r = run_knix(["run", "--net", "offline", "--", str(topology)])
        assert r.returncode == 0, r
        cpus, ram, free = map(int, r.stdout.split())
        assert cpus == int(subprocess.check_output(["sysctl", "-n", "hw.logicalcpu"])), r
        assert ram == int(subprocess.check_output(["sysctl", "-n", "hw.memsize"])) and 0 < free <= ram, r
        _, limited = run_knix(["run", "--mem-limit", "64", "--net", "offline", "--", str(topology), "limited"])
        assert limited.returncode == 0, limited
        print(f"[T-MAC-CPU] PASS ({dt:.2f}ms) {cpus} CPUs, {ram} bytes, affinity, sysfs, procfs and sysinfo")

        video = compile_c((ROOT / "tests/fixtures/video_arm64.c").read_text(), tmp / "video.elf")
        camera = tmp / "camera"
        camera.mkdir()
        pipe = camera / "frames.i420"
        args = ["run", "--ro-dir", "/mnt/video-input", str(camera), "--", str(video)]
        pipe.write_bytes(b"not a camera")
        _, r = run_knix(args)
        assert r.returncode == 0, r
        pipe.unlink()
        os.mkfifo(pipe, 0o600)
        for cmd in (["run", "--", str(video)], args + ["probe"], args + ["unmap"], args + ["replace"]):
            _, r = run_knix(cmd)
            assert r.returncode == 0, r
        for _ in range(2):
            with subprocess.Popen([str(KNIX), *args, "stream"]) as proc:
                deadline = time.monotonic() + 3
                while True:
                    try:
                        writer = os.open(pipe, os.O_WRONLY | os.O_NONBLOCK)
                        break
                    except OSError as error:
                        if error.errno != errno.ENXIO or proc.poll() is not None or time.monotonic() >= deadline:
                            raise
                        time.sleep(.005)
                with os.fdopen(writer, 'wb', buffering=0) as stream:
                    data = memoryview(bytes(range(256)) * 1800)
                    while data:
                        assert time.monotonic() < deadline and select.select([], [writer], [], 2)[1]
                        data = data[stream.write(data[:8192]) or 0:]
                    assert proc.wait(timeout=3) == 0, proc.returncode
                    try:
                        stream.write(b'x')
                    except BrokenPipeError:
                        pass
                    else:
                        raise AssertionError("camera reader survived guest shutdown")
        print("[T-MAC-VIDEO] PASS V4L2 opt-in, I420, mapping invalidation, stop and restart")

        udp = compile_c((ROOT / "tests/fixtures/udp_message_arm64.c").read_text(), tmp / "udp.elf")
        dt, r = run_knix(["run", "--net", "loopback", "--", str(udp)])
        assert r.returncode == 0, r
        print(f"[T-MAC-UDP] PASS ({dt:.2f}ms) v4/v6 peer, scatter, peek, truncation and nonblocking read")

        netlink = compile_c((ROOT / "tests/fixtures/netlink_arm64.c").read_text(), tmp / "netlink.elf")
        for mode in ("offline", "loopback", "online", "restricted"):
            net = ["online", "--block-private"] if mode == "restricted" else [mode]
            args = ["run", "--net", *net, "--", str(netlink)]
            if mode != "offline":
                args.append(mode)
            dt, r = run_knix(args)
            assert r.returncode == 0, r
            print(f"[T-MAC-NETLINK] PASS ({dt:.2f}ms) {mode} device monitor and interface dump")

        discard = compile_c(r"""
#include <sys/mman.h>
#include <string.h>
#include <unistd.h>
int main(void) {
    size_t n=sysconf(_SC_PAGESIZE);
    unsigned char *p=mmap(0,4*n,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if(p==MAP_FAILED) return 1;
    memset(p,77,4*n);
    if(mprotect(p+n,n,PROT_READ) || madvise(p+n,n+1,MADV_DONTNEED)) return 2;
    for(size_t i=0;i<4*n;i++) if(p[i]!=(i>=n && i<3*n?0:77)) return 3;
    if(mprotect(p+n,n,PROT_READ|PROT_WRITE)) return 4;
    p[n]=55;
    if(mmap(p+2*n,n,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS|MAP_FIXED,-1,0)!=p+2*n) return 5;
    p[2*n]=44;
    if(madvise(p,4*n,MADV_DONTNEED) || p[2*n]!=44 || p[n] || p[3*n]) return 6;
    if(mmap(p+2*n,n,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED,-1,0)!=p+2*n) return 7;
    if(mprotect(p+2*n,n,PROT_READ) || p[2*n]) return 8;
    if(mmap(p+2*n,n,PROT_READ,MAP_SHARED|MAP_ANONYMOUS|MAP_FIXED,-1,0)!=p+2*n) return 9;
    return munmap(p,4*n)!=0;
}
""", tmp / "discard.elf")
        dt, r = run_knix(["run", "--net", "offline", "--", str(discard)])
        assert r.returncode == 0, r
        print(f"[T-MAC-DISCARD] PASS ({dt:.2f}ms) anonymous discard, partial protection and shared replacement")

        fd_paths = compile_c((ROOT / "tests/fixtures/guest_fd_paths.c").read_text(), tmp / "fd-paths.elf")
        dt, r = run_knix(["run", "--net", "offline", "--rw", str(ws), "--", str(fd_paths)])
        assert r.returncode == 0, r
        print(f"[T-MAC-FD-PATH] PASS ({dt:.2f}ms) cross-process rename, replacement, unlink and dup")

        notify = compile_c((ROOT / "tests/fixtures/guest_notify.c").read_text(), tmp / "notify.elf")
        dt, r = run_knix(["run", "--net", "offline", "--rw", str(ws), "--", str(notify)])
        assert r.returncode == 0 and b"PASS Linux file notifications" in r.stdout, r
        print(f"[T-MAC-NOTIFY] PASS ({dt:.2f}ms) inotify, epoll, duplicate descriptors and rename cookies")

        # The dynamic binary is present but its ELF interpreter is not mounted.
        source = ROOT / "tests/fixtures/exec_memory.c"
        memory = compile_c(source.read_text(), tmp / "exec-memory.elf")
        subprocess.run([ZIG, "cc", "-target", "aarch64-linux-gnu", "-fPIE", "-pie", "-O2",
                        str(source), "-o", str(tmp / "missing-loader.elf")], check=True)
        dt, r = run_knix(["run", "--net", "offline", "--ro-dir", "/bin", str(tmp), "--", str(memory)])
        assert r.returncode == 0 and b"PASS exec memory" in r.stdout and b"PASS parent image" in r.stdout, r
        print(f"[T-MAC-EXEC] PASS ({dt:.2f}ms) ten replacements, shared mappings, failure rollback, parent isolation and descriptor inheritance")

        # Mount the same code at PT_INTERP. Its entry exits directly after
        # checking its own relocated instructions, before jumping to main.
        dt, r = run_knix(["run", "--net", "offline", "--ro", "/lib/ld-linux-aarch64.so.1",
                          str(loader_tail), "--", str(tmp / "missing-loader.elf")])
        assert r.returncode == 0, r
        print(f"[T-MAC-INTERP-TAIL] PASS ({dt:.2f}ms) partial executable page in PT_INTERP")

        filters = compile_c((ROOT / "tests/fixtures/guest_filter.c").read_text(), tmp / "filters.elf")
        dt, r = run_knix(["run", "--net", "offline", "--ro-dir", "/bin", str(tmp), "--", str(filters)])
        assert r.returncode == 0 and b"PASS guest filters" in r.stdout, r
        print(f"[T-MAC-FILTER] PASS ({dt:.2f}ms) validation, stacking and fork inheritance")

        scope = compile_c((ROOT / "tests/fixtures/guest_scope.c").read_text(), tmp / "scope.elf")
        with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="knix-ipc-") as runtime:
            dt, r = run_knix(["run", "--uid", "1201", "--gid", "1202", "--net", "offline",
                              "--rw", str(ws), "--rw-dir", "/run/user/1201", runtime, "--", str(scope)])
            assert r.returncode == 0 and b"PASS user namespace" in r.stdout, r
            assert not (ws / "socket").exists()
        print(f"[T-MAC-SCOPE] PASS ({dt:.2f}ms) mapping, capability drop, private Unix sockets and pselect6 descriptor sets")

        shared = compile_c(r"""
#include <errno.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
int main(void) {
    const size_t page = 16384;
    int fd = open("/dev/shm/region", O_CREAT | O_EXCL | O_RDWR, 0600);
    if (fd < 0 || ftruncate(fd, 3*page)) return 1;
    int ro = open("/dev/shm/region", O_RDONLY);
    if (ro < 0 || unlink("/dev/shm/region")) return 2;
    volatile char *a = mmap(NULL,3*page,PROT_READ|PROT_WRITE,MAP_SHARED,fd,0);
    volatile char *b = mmap(NULL,page,PROT_READ,MAP_SHARED,ro,2*page);
    volatile char *anon = mmap(NULL,page,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
    if (a == MAP_FAILED || b == MAP_FAILED || anon == MAP_FAILED) return 3;
    a[2*page] = 42;
    if (b[0] != 42) return 4;
    if (mmap(NULL,page,PROT_WRITE|PROT_READ,MAP_SHARED,ro,0) != MAP_FAILED || errno != EACCES) return 5;
    if (mprotect((void *)b,page,PROT_WRITE|PROT_READ) != -1 || errno != EACCES) return 6;
    if (munmap((void *)(a+page),page)) return 7;
    if (mprotect((void *)(a+2*page),page,PROT_EXEC|PROT_READ) != -1 || errno != EACCES) return 8;
    close(fd);
    close(ro);
    pid_t child = fork();
    if (child < 0) return 9;
    if (!child) {
        a[2*page] = 73;
        anon[0] = 17;
        _exit(0);
    }
    int status;
    if (waitpid(child,&status,0) != child || status) return 10;
    if (b[0] != 73 || anon[0] != 17) return 11;
    unsigned char vec[516] = {0};
    volatile char *pages = mmap(NULL,515*page,PROT_READ|PROT_WRITE,MAP_ANONYMOUS|MAP_PRIVATE,-1,0);
    if (pages == MAP_FAILED) return 18;
    pages[514*page] = pages[0] = 77;
    vec[515] = 55;
    if (mincore((void *)pages,514*page+1,vec) || vec[0]!=1 || vec[514]!=1 || vec[515]!=55) return 19;
    for (int i=0;i<515;i++) if (vec[i]>1) return 20;
    if (mincore((void *)(pages+1),page,vec)!=-1 || errno!=EINVAL) return 21;
    if (mincore((void *)pages,page,NULL)!=-1 || errno!=EFAULT) return 22;
    if (munmap((void *)(pages+page),page)) return 23;
    if (mincore((void *)pages,3*page,vec)!=-1 || errno!=ENOMEM) return 24;
    if (munmap((void *)pages,515*page)) return 25;
    // Live frame pools can exceed 512 mappings. All remain non-executable.
    void *pool[768];
    for (int i=0;i<768;i++) {
        pool[i] = mmap(NULL,page,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
        if (pool[i] == MAP_FAILED) return 15;
    }
    for (int i=0;i<768;i++) {
        if (mprotect(pool[i],page,PROT_EXEC|PROT_READ) != -1 || errno!=EACCES) return 16;
        if (munmap(pool[i],page)) return 17;
    }
    // A sub-page unmap must preserve live siblings on Darwin. Conversely,
    // unmapping a whole non-aligned frame must release its padded tail.
    for (int i=0;i<1024;i++) {
        size_t length = i%2 ? 426416 : 8192;
        char *v = mmap(NULL,length,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
        if (v == MAP_FAILED) return 12;
        v[length-1] = 77;
        if (munmap(v,4096) || v[length-1]!=77) return 13;
        if (munmap(v,length)) return 14;
    }
    return 0;
}
""", tmp / "shared.elf")
        dt, r = run_knix(["run", "--rw-dir", "/dev/shm", str(ws), "--", str(shared)])
        assert r.returncode == 0, r
        print(f"[T-MAC-SHM] PASS ({dt:.2f}ms) shared views, unlink, offsets, permissions and fork")

        rights = compile_c((ROOT / "tests/fixtures/shared_rights.c").read_text(), tmp / "rights.elf")
        dt, r = run_knix(["run", "--timeout", "3000", "--rw-dir", "/dev/shm", str(ws), "--", str(rights)])
        assert r.returncode == 0, r
        print(f"[T-MAC-RIGHTS] PASS ({dt:.2f}ms) SCM_RIGHTS, CLOEXEC, truncation and cross-process mappings")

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
    int pinned = !strcmp(mode,"names");
    if (pinned) {
        if (access("/etc/hosts", R_OK) || !access("/etc/hosts", W_OK)) return 41;
        FILE *f = fopen("/etc/hosts", "r");
        char table[513]={0};
        if (!f || !fread(table,1,512,f) || !strstr(table,"127.0.0.1 localhost\n")) return 42;
        fclose(f);
        mode = "loopback";
    }
    if (strcmp(mode, "loopback") == 0) {
        int s = socket(AF_INET, SOCK_STREAM, 0);
        if (s < 0) return 20;
        struct sockaddr_in ext = {0};
        ext.sin_family = AF_INET;
        ext.sin_port = htons(80);
        inet_pton(AF_INET, "1.1.1.1", &ext.sin_addr);
        if (connect(s, (struct sockaddr *)&ext, sizeof(ext)) == 0 || errno != (pinned ? EPERM : ENETUNREACH)) return 21;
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
            ("names", ["--net", "online", "--egress-allow-domains", "localhost"], b"LOOPBACK_OK"),
            ("block_private", ["--net", "online", "--block-private"], b"BLOCK_PRIVATE_OK"),
        ]:
            dt, r = run_knix(["run", *extra, "--", str(net_prog), mode, str(srv_port)])
            assert r.returncode == 0 and expect in r.stdout, (mode, r)
        srv.close()
        for args in [["--block-private"], ["--egress-deny-domains", "LOCALHOST"]]:
            _, r = run_knix(["run", "--net", "online", "--egress-allow-domains", "localhost", *args,
                             "--", str(net_prog), "names", str(srv_port)])
            assert r.returncode == 2 and b"domain policy" in r.stderr, r
        _, r = run_knix(["run", "--net", "online", "--block-private", "--egress-allow-domains",
                         "dev.example=127.0.0.1", "--", str(net_prog), "names", str(srv_port)])
        assert r.returncode == 2 and b"domain policy" in r.stderr, r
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

        for trap in (0xd4296c00, 0xd4296c20, 0xd4296c40):
            bad_asm.write_text(f".text\n.global _start\n_start:\n    .inst {trap:#x}\n    ret\n")
            bad_elf = compile_asm(bad_asm, tmp / "bad_trap.elf")
            _, r = run_knix(["run", "--", str(bad_elf)])
            assert r.returncode == 126 and b"forbidden" in r.stderr, r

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
