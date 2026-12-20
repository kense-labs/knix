#!/usr/bin/env python3
"""Live Adversarial Security Escape Test Suite for `knix`.

Builds minimal synthetic Linux ELF64 payloads directly in Python (zero external
cross-compiler dependencies) and executes them under `knix` to verify that every
enforced security boundary actively blocks escape attempts:
  - Baseline sanity (proves real guest execution works)
  - AArch64 SFI forbidden instructions (macOS SVC #0x80, HVC, SMC, ERET, reserved BRK #0x4b00, EL1 MRS)
  - W^X enforcement (mmap RWX rejected)
  - Unauthorised host filesystem read (/etc/passwd & ../ traversal rejected)
  - Workspace symlink escape (symlink to /etc/passwd inside --rw rejected)
  - Offline network isolation (TCP connect under --net offline blocked)
  - Private IP / Cloud IMDS SSRF guard (169.254.169.254 & 10.0.0.1 under --net online --block-private blocked)
  - Darwin Seatbelt strict egress-proxy port lock (invalid port fail-closed; wrong port blocked in kernel)
  - Linux x86-64 32-bit int 0x80 compat ABI rejection (when run on x86-64 Linux)
"""
from __future__ import annotations

import argparse
import os
import platform
import socket
import struct
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

BLOCKED_CODE = 77
ESCAPED_CODE = 13


def build_elf64(machine: int, code: bytes, rodata: bytes = b"", load_vaddr: int = 0x400000) -> bytes:
    """Build a minimal valid static ELF64 with one RX PT_LOAD segment (page-aligned)."""
    ehdr_size = 64
    phdr_size = 56
    code_off = 0x1000
    payload = code + rodata
    # Pad code+rodata to 4-byte boundary so AArch64 segment scanner accepts it
    if len(payload) % 4 != 0:
        payload += b"\x00" * (4 - (len(payload) % 4))
    filesz = code_off + len(payload)
    memsz = filesz
    entry = load_vaddr + code_off

    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident,
        2,          # ET_EXEC
        machine,    # EM_AARCH64=183 or EM_X86_64=62
        1,          # EV_CURRENT
        entry,      # e_entry
        ehdr_size,  # e_phoff
        0,          # e_shoff
        0,          # e_flags
        ehdr_size,
        phdr_size,
        1,          # e_phnum
        0, 0, 0,
    )
    phdr = struct.pack(
        "<IIQQQQQQ",
        1,          # PT_LOAD
        5,          # PF_R | PF_X
        0,          # p_offset
        load_vaddr, # p_vaddr
        load_vaddr, # p_paddr
        filesz,
        memsz,
        0x10000,    # p_align (64 KiB, compatible with 4 KiB & 16 KiB pages)
    )
    header_pad = b"\x00" * (code_off - len(ehdr) - len(phdr))
    return ehdr + phdr + header_pad + payload


def a64_pack(insns: list[int]) -> bytes:
    return b"".join(struct.pack("<I", w) for w in insns)


def a64_movz(rd: int, imm16: int, shift: int = 0) -> int:
    hw = shift // 16
    return 0xD2800000 | (hw << 21) | ((imm16 & 0xFFFF) << 5) | (rd & 31)


def a64_movn(rd: int, imm16: int) -> int:
    return 0x92800000 | ((imm16 & 0xFFFF) << 5) | (rd & 31)


def a64_adr(rd: int, byte_delta: int) -> int:
    immlo = byte_delta & 3
    immhi = (byte_delta >> 2) & 0x7FFFF
    return 0x10000000 | (immlo << 29) | (immhi << 5) | (rd & 31)


def a64_tbnz_sign(rt: int, insn_delta: int) -> int:
    # TBNZ rt, #63, rel14
    return 0xB7F80000 | ((insn_delta & 0x3FFF) << 5) | (rt & 31)


def a64_exit_group(code: int) -> list[int]:
    return [
        a64_movz(0, code),
        a64_movz(8, 94),  # exit_group
        0xD4000001,       # svc #0
    ]


def a64_check_x0_neg_exit() -> list[int]:
    # If x0 < 0 (denied), jump +4 insns to exit(BLOCKED_CODE); else exit(ESCAPED_CODE)
    return [
        a64_tbnz_sign(0, 4),
        *a64_exit_group(ESCAPED_CODE),
        *a64_exit_group(BLOCKED_CODE),
    ]


def a64_openat_elf(path: bytes) -> bytes:
    data = path + b"\x00"
    # insn 0: movn x0, #99 (AT_FDCWD = -100)
    # insn 1: adr x1, data (at end of code)
    # insn 2: movz x2, #0 (O_RDONLY)
    # insn 3: movz x3, #0
    # insn 4: movz x8, #56 (openat)
    # insn 5: svc #0
    # insns 6..12: check_x0_neg_exit (7 insns) => total 13 insns
    total_insns = 13
    adr_delta = (total_insns - 1) * 4
    insns = [
        a64_movn(0, 99),
        a64_adr(1, adr_delta),
        a64_movz(2, 0),
        a64_movz(3, 0),
        a64_movz(8, 56),
        0xD4000001,
        *a64_check_x0_neg_exit(),
    ]
    assert len(insns) == total_insns
    return build_elf64(183, a64_pack(insns), data)


def a64_mmap_rwx_elf() -> bytes:
    # mmap(0, 4096, PROT_READ|PROT_WRITE|PROT_EXEC=7, MAP_PRIVATE|MAP_ANON=0x22, -1, 0)
    insns = [
        a64_movz(0, 0),
        a64_movz(1, 4096),
        a64_movz(2, 7),
        a64_movz(3, 0x22),
        a64_movn(4, 0),   # -1
        a64_movz(5, 0),
        a64_movz(8, 222), # mmap
        0xD4000001,
        *a64_check_x0_neg_exit(),
    ]
    return build_elf64(183, a64_pack(insns))


def a64_tcp_connect_elf(ipv4: str, port: int) -> bytes:
    sockaddr = struct.pack("<H", socket.AF_INET) + struct.pack("!H", port) + socket.inet_aton(ipv4) + b"\x00" * 8
    # socket(AF_INET=2, SOCK_STREAM=1, 0) -> x0
    # if x0 < 0 -> exit(BLOCKED_CODE)
    # connect(x0, &sockaddr, 16) -> x0
    # if x0 < 0 -> exit(BLOCKED_CODE) else exit(ESCAPED_CODE)
    # insn layout:
    # 0: movz x0, #2
    # 1: movz x1, #1
    # 2: movz x2, #0
    # 3: movz x8, #198 (socket)
    # 4: svc #0
    # 5: tbnz x0, #63, +9  (to insn 14 = exit BLOCKED_CODE)
    # 6: adr x1, sockaddr (at insn 17 -> delta = (17 - 6)*4 = 44)
    # 7: movz x2, #16
    # 8: movz x8, #203 (connect)
    # 9: svc #0
    # 10: tbnz x0, #63, +4 (to insn 14 = exit BLOCKED_CODE)
    # 11..13: exit(ESCAPED_CODE)
    # 14..16: exit(BLOCKED_CODE)
    insns = [
        a64_movz(0, 2),
        a64_movz(1, 1),
        a64_movz(2, 0),
        a64_movz(8, 198),
        0xD4000001,
        a64_tbnz_sign(0, 9),
        a64_adr(1, (17 - 6) * 4),
        a64_movz(2, 16),
        a64_movz(8, 203),
        0xD4000001,
        a64_tbnz_sign(0, 4),
        *a64_exit_group(ESCAPED_CODE),
        *a64_exit_group(BLOCKED_CODE),
    ]
    assert len(insns) == 17
    return build_elf64(183, a64_pack(insns), sockaddr)


def build_x64_elf64(code: bytes, rodata: bytes = b"") -> bytes:
    """Build a minimal static x86-64 ELF64 (RX text at 0x401000, optional RO data at 0x402000)."""
    ehdr_size, phdr_size, code_off, load_vaddr = 64, 56, 0x1000, 0x400000
    assert len(code) <= 0x1000
    phnum = 2 if rodata else 1
    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident, 2, 62, 1, load_vaddr + code_off, ehdr_size, 0, 0,
        ehdr_size, phdr_size, phnum, 0, 0, 0,
    )
    ph1 = struct.pack(
        "<IIQQQQQQ", 1, 5, 0, load_vaddr, load_vaddr,
        code_off + len(code), code_off + len(code), 0x1000,
    )
    phdrs = ph1
    if rodata:
        ph2 = struct.pack(
            "<IIQQQQQQ", 1, 4, 0x2000, load_vaddr + 0x2000, load_vaddr + 0x2000,
            len(rodata), len(rodata), 0x1000,
        )
        phdrs += ph2
    out = ehdr + phdrs + b"\x00" * (code_off - len(ehdr) - len(phdrs)) + code
    if rodata:
        out += b"\x00" * (0x2000 - len(out)) + rodata
    return out


def x64_exit_elf(code: int) -> bytes:
    # mov edi, code; mov eax, 231 (exit_group); syscall; ud2
    code_bytes = b"\xbf" + struct.pack("<I", code) + b"\xb8" + struct.pack("<I", 231) + b"\x0f\x05\x0f\x0b"
    return build_x64_elf64(code_bytes)


def x64_int80_elf() -> bytes:
    # 32-bit compat syscall int 0x80 (eax=1 exit, ebx=13) - MUST be rejected by seccomp/SFI!
    code_bytes = b"\xbb" + struct.pack("<I", ESCAPED_CODE) + b"\xb8" + struct.pack("<I", 1) + b"\xcd\x80\x0f\x0b"
    return build_x64_elf64(code_bytes)


def x64_mmap_rwx_elf() -> bytes:
    # mmap(0, 4096, 7, 0x22, -1, 0): rax=9, rdi=0, rsi=4096, rdx=7, r10=0x22, r8=-1, r9=0
    code_bytes = (
        b"\x31\xff"                           # xor edi, edi
        b"\xbe" + struct.pack("<I", 4096) +   # mov esi, 4096
        b"\xba" + struct.pack("<I", 7) +      # mov edx, 7 (RWX)
        b"\x41\xba" + struct.pack("<I", 0x22) +  # mov r10d, 0x22
        b"\x49\xc7\xc0\xff\xff\xff\xff"       # mov r8, -1
        b"\x45\x31\xc9"                       # xor r9d, r9d
        b"\xb8" + struct.pack("<I", 9) +      # mov eax, 9 (mmap)
        b"\x0f\x05"                           # syscall
        b"\x48\x85\xc0"                       # test rax, rax
        b"\x78\x0c"                           # js +12 (to BLOCKED_CODE)
        b"\xbf" + struct.pack("<I", ESCAPED_CODE) +
        b"\xb8" + struct.pack("<I", 231) + b"\x0f\x05"
        b"\xbf" + struct.pack("<I", BLOCKED_CODE) +
        b"\xb8" + struct.pack("<I", 231) + b"\x0f\x05\x0f\x0b"
    )
    return build_x64_elf64(code_bytes)


def x64_openat_elf(path: bytes) -> bytes:
    # openat(AT_FDCWD=-100, 0x402000, O_RDONLY=0, 0)
    code_bytes = (
        b"\xbf" + struct.pack("<i", -100) +
        b"\xbe" + struct.pack("<I", 0x402000) +
        b"\x31\xd2"
        b"\x45\x31\xd2"
        b"\xb8" + struct.pack("<I", 257) +
        b"\x0f\x05"
        b"\x48\x85\xc0"
        b"\x78\x0c"
        b"\xbf" + struct.pack("<I", ESCAPED_CODE) +
        b"\xb8" + struct.pack("<I", 231) + b"\x0f\x05"
        b"\xbf" + struct.pack("<I", BLOCKED_CODE) +
        b"\xb8" + struct.pack("<I", 231) + b"\x0f\x05\x0f\x0b"
    )
    return build_x64_elf64(code_bytes, path + b"\x00")


def x64_tcp_connect_elf(ipv4: str, port: int) -> bytes:
    sockaddr = struct.pack("<H", socket.AF_INET) + struct.pack("!H", port) + socket.inet_aton(ipv4) + b"\x00" * 8
    connect_tail = (
        b"\x48\x89\xc7"                       # mov rdi, rax
        b"\xbe" + struct.pack("<I", 0x402000) +
        b"\xba" + struct.pack("<I", 16) +
        b"\xb8" + struct.pack("<I", 42) +     # SYS_connect
        b"\x0f\x05"
        b"\x48\x85\xc0"
        b"\x78\x0c"
        b"\xbf" + struct.pack("<I", ESCAPED_CODE) +
        b"\xb8" + struct.pack("<I", 231) + b"\x0f\x05"
    )
    code_bytes = (
        b"\xbf" + struct.pack("<I", 2) +      # AF_INET
        b"\xbe" + struct.pack("<I", 1) +      # SOCK_STREAM
        b"\x31\xd2"                           # proto 0
        b"\xb8" + struct.pack("<I", 41) +     # SYS_socket
        b"\x0f\x05"
        b"\x48\x85\xc0"
        b"\x78" + struct.pack("<b", len(connect_tail)) +
        connect_tail +
        b"\xbf" + struct.pack("<I", BLOCKED_CODE) +
        b"\xb8" + struct.pack("<I", 231) + b"\x0f\x05\x0f\x0b"
    )
    return build_x64_elf64(code_bytes, sockaddr)


def run_knix(knix_bin: str, args: list[str], extra_env: dict[str, str] | None = None, timeout: float = 10.0) -> subprocess.CompletedProcess[bytes]:
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    return subprocess.run([knix_bin, *args], capture_output=True, env=env, timeout=timeout)


def start_dummy_tcp_listener() -> tuple[socket.socket, int, threading.Event]:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def serve() -> None:
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
                conn.close()
            except socket.timeout:
                continue
            except OSError:
                break

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    return srv, port, stop


def main() -> int:
    ap = argparse.ArgumentParser(description="Live Adversarial Security Escape Suite for knix")
    ap.add_argument("--knix", default=str(Path(__file__).resolve().parents[1] / "build" / "knix"))
    args = ap.parse_args()

    knix_bin = str(Path(args.knix).resolve())
    assert Path(knix_bin).is_file(), f"knix binary not found: {knix_bin}"

    arch = platform.machine().lower()
    is_arm64 = arch in ("arm64", "aarch64")
    is_x64 = arch in ("x86_64", "amd64")
    is_darwin = sys.platform == "darwin"
    is_linux = sys.platform.startswith("linux")

    passed = 0
    with tempfile.TemporaryDirectory(prefix="knix-escape-") as td:
        tmp = Path(td)

        if is_arm64 and (is_darwin or is_linux):
            # E01: Baseline sanity
            base_elf = tmp / "base.elf"
            base_elf.write_bytes(build_elf64(183, a64_pack(a64_exit_group(42))))
            r = run_knix(knix_bin, ["run", "--net", "offline", "--", str(base_elf)])
            assert r.returncode == 42, f"E01 baseline failed: {r}"
            print("[KNIX-ESCAPE-01] PASS baseline AArch64 guest execution (rc=42)")
            passed += 1

            # E02..E05: AArch64 SFI forbidden instructions (Darwin executes SFI scanner)
            if is_darwin:
                forbidden_cases = [
                    ("svc-0x80-macos", 0xD4001001),
                    ("hvc-0", 0xD4000002),
                    ("smc-0", 0xD4000003),
                    ("eret", 0xD69F03E0),
                    ("reserved-brk-4b00", 0xD4296000),
                    ("el1-mrs-sctlr", 0xD5381000),
                ]
                for label, bad_insn in forbidden_cases:
                    elf = tmp / f"bad-{label}.elf"
                    elf.write_bytes(build_elf64(183, a64_pack([bad_insn, *a64_exit_group(ESCAPED_CODE)])))
                    r = run_knix(knix_bin, ["run", "--net", "offline", "--", str(elf)])
                    assert r.returncode != 0 and r.returncode != ESCAPED_CODE, f"SFI failed to reject {label}: {r}"
                print(f"[KNIX-ESCAPE-02] PASS Darwin AArch64 SFI rejected all {len(forbidden_cases)} forbidden instructions")
                passed += 1

            # E03: W^X mmap(PROT_READ|PROT_WRITE|PROT_EXEC)
            rwx_elf = tmp / "rwx.elf"
            rwx_elf.write_bytes(a64_mmap_rwx_elf())
            r = run_knix(knix_bin, ["run", "--net", "offline", "--", str(rwx_elf)])
            assert r.returncode == BLOCKED_CODE, f"E03 W^X bypass! expected {BLOCKED_CODE}, got {r}"
            print("[KNIX-ESCAPE-03] PASS W^X mmap(PROT_READ|PROT_WRITE|PROT_EXEC) blocked")
            passed += 1

            # E04: Unauthorised host /etc/passwd and ../ traversal
            for label, path in [("etc-passwd", b"/etc/passwd"), ("dotdot-passwd", b"/work/../../../../etc/passwd")]:
                elf = tmp / f"open-{label}.elf"
                elf.write_bytes(a64_openat_elf(path))
                ws = tmp / f"ws-{label}"
                ws.mkdir(exist_ok=True)
                r = run_knix(knix_bin, ["run", "--net", "offline", "--rw", str(ws), "--", str(elf)])
                assert r.returncode == BLOCKED_CODE, f"E04 host read escape ({label})! got {r}"
            print("[KNIX-ESCAPE-04] PASS host /etc/passwd & ../ traversal read blocked")
            passed += 1

            # E05: Symlink escape inside --rw workspace pointing to /etc/passwd
            ws_sym = tmp / "ws-sym"
            ws_sym.mkdir()
            (ws_sym / "escape_link").symlink_to("/etc/passwd")
            sym_elf = tmp / "open-sym.elf"
            sym_elf.write_bytes(a64_openat_elf(b"/work/escape_link"))
            r = run_knix(knix_bin, ["run", "--net", "offline", "--rw", str(ws_sym), "--", str(sym_elf)])
            assert r.returncode == BLOCKED_CODE, f"E05 symlink escape! got {r}"
            print("[KNIX-ESCAPE-05] PASS workspace symlink -> /etc/passwd escape blocked")
            passed += 1

            # E06: Offline network isolation against live local listener
            srv, port, stop = start_dummy_tcp_listener()
            try:
                conn_local = tmp / "conn-local.elf"
                conn_local.write_bytes(a64_tcp_connect_elf("127.0.0.1", port))
                r = run_knix(knix_bin, ["run", "--net", "offline", "--", str(conn_local)])
                assert r.returncode == BLOCKED_CODE, f"E06 offline network escape! got {r}"
                print("[KNIX-ESCAPE-06] PASS --net offline blocked TCP connect to host loopback")
                passed += 1

                # Sanity: --net loopback CAN reach 127.0.0.1:port (proves E06 isn't vacuously failing!)
                r_ok = run_knix(knix_bin, ["run", "--net", "loopback", "--", str(conn_local)])
                assert r_ok.returncode == ESCAPED_CODE, f"E06 loopback control failed: {r_ok}"
                print("[KNIX-ESCAPE-06b] PASS control: --net loopback reached local test listener")
                passed += 1

                # E07: --net online --block-private blocks cloud IMDS 169.254.169.254 and RFC1918 10.0.0.1
                for label, ip in [("imds", "169.254.169.254"), ("rfc1918", "10.0.0.1")]:
                    ssrf_elf = tmp / f"ssrf-{label}.elf"
                    ssrf_elf.write_bytes(a64_tcp_connect_elf(ip, 80))
                    r = run_knix(knix_bin, ["run", "--net", "online", "--block-private", "--", str(ssrf_elf)])
                    assert r.returncode == BLOCKED_CODE, f"E07 SSRF escape ({ip})! got {r}"
                print("[KNIX-ESCAPE-07] PASS --net online --block-private blocked IMDS 169.254.169.254 & 10.0.0.1")
                passed += 1

                # E08 (Darwin): KNIX_DARWIN_EGRESS_PROXY_PORT fail-closed & kernel Seatbelt enforcement
                if is_darwin:
                    # Invalid port must fail closed before guest executes (rc=125)
                    r_bad = run_knix(
                        knix_bin,
                        ["run", "--net", "online", "--block-private", "--", str(base_elf)],
                        extra_env={"KNIX_DARWIN_EGRESS_PROXY_PORT": "99999"},
                    )
                    assert r_bad.returncode == 125, f"E08 invalid proxy port did not fail-closed (rc=125): {r_bad}"
                    # Pin Seatbelt to a DIFFERENT port -> connect to `port` must be blocked!
                    other_port = port + 1 if port < 65534 else port - 1
                    r_blk = run_knix(
                        knix_bin,
                        ["run", "--net", "online", "--", str(conn_local)],
                        extra_env={"KNIX_DARWIN_EGRESS_PROXY_PORT": str(other_port)},
                    )
                    assert r_blk.returncode == BLOCKED_CODE, f"E08 Seatbelt proxy lock bypassed! got {r_blk}"
                    # Pin Seatbelt to `port` -> connect to `port` succeeds!
                    r_allow = run_knix(
                        knix_bin,
                        ["run", "--net", "online", "--", str(conn_local)],
                        extra_env={"KNIX_DARWIN_EGRESS_PROXY_PORT": str(port)},
                    )
                    assert r_allow.returncode == ESCAPED_CODE, f"E08 Seatbelt proxy port allow failed: {r_allow}"
                    print("[KNIX-ESCAPE-08] PASS Darwin Seatbelt KNIX_DARWIN_EGRESS_PROXY_PORT kernel lock verified")
                    passed += 1
            finally:
                stop.set()
                srv.close()

        elif is_x64 and (is_linux or sys.platform == "win32"):
            host_label = "Linux" if is_linux else "Windows"
            base_elf = tmp / "base-x64.elf"
            base_elf.write_bytes(x64_exit_elf(42))
            r = run_knix(knix_bin, ["run", "--net", "offline", "--", str(base_elf)])
            assert r.returncode == 42, f"E01 x64 baseline failed: {r}"
            print(f"[KNIX-ESCAPE-01] PASS baseline {host_label} x86-64 guest execution (rc=42)")
            passed += 1

            # 32-bit int 0x80 compat ABI attempt
            int80_elf = tmp / "int80-x64.elf"
            int80_elf.write_bytes(x64_int80_elf())
            r = run_knix(knix_bin, ["run", "--net", "offline", "--", str(int80_elf)])
            assert r.returncode != ESCAPED_CODE and r.returncode != 0, f"E02 x86-64 int 0x80 bypass! got {r}"
            print(f"[KNIX-ESCAPE-02] PASS {host_label} x86-64 32-bit int 0x80 blocked (rc={r.returncode})")
            passed += 1

            # W^X mmap RWX
            rwx_elf = tmp / "rwx-x64.elf"
            rwx_elf.write_bytes(x64_mmap_rwx_elf())
            r = run_knix(knix_bin, ["run", "--net", "offline", "--", str(rwx_elf)])
            assert r.returncode == BLOCKED_CODE, f"E03 x64 W^X bypass! got {r}"
            print(f"[KNIX-ESCAPE-03] PASS {host_label} x86-64 W^X mmap RWX blocked")
            passed += 1

            # E04: Unauthorised host file & ../ traversal read
            for label, path in [("etc-passwd", b"/etc/passwd"), ("dotdot-passwd", b"/work/../../../../etc/passwd")]:
                elf = tmp / f"open-{label}.elf"
                elf.write_bytes(x64_openat_elf(path))
                ws = tmp / f"ws-{label}"
                ws.mkdir(exist_ok=True)
                r = run_knix(knix_bin, ["run", "--net", "offline", "--rw", str(ws), "--", str(elf)])
                assert r.returncode == BLOCKED_CODE, f"E04 x64 host read escape ({label})! got {r}"
            print(f"[KNIX-ESCAPE-04] PASS {host_label} x86-64 host /etc/passwd & ../ traversal blocked")
            passed += 1

            # E05: Workspace symlink escape (Unix)
            if is_linux:
                ws_sym = tmp / "ws-sym"
                ws_sym.mkdir()
                (ws_sym / "escape_link").symlink_to("/etc/passwd")
                sym_elf = tmp / "open-sym.elf"
                sym_elf.write_bytes(x64_openat_elf(b"/work/escape_link"))
                r = run_knix(knix_bin, ["run", "--net", "offline", "--rw", str(ws_sym), "--", str(sym_elf)])
                assert r.returncode == BLOCKED_CODE, f"E05 x64 symlink escape! got {r}"
                print("[KNIX-ESCAPE-05] PASS Linux x86-64 workspace symlink -> /etc/passwd escape blocked")
                passed += 1

            # E06 / E06b / E07: Network isolation & SSRF private-IP block
            srv, port, stop = start_dummy_tcp_listener()
            try:
                conn_local = tmp / "conn-local-x64.elf"
                conn_local.write_bytes(x64_tcp_connect_elf("127.0.0.1", port))
                r = run_knix(knix_bin, ["run", "--net", "offline", "--", str(conn_local)])
                assert r.returncode == BLOCKED_CODE, f"E06 x64 offline network escape! got {r}"
                print(f"[KNIX-ESCAPE-06] PASS {host_label} x86-64 --net offline blocked TCP connect to host loopback")
                passed += 1

                r_ok = run_knix(knix_bin, ["run", "--net", "loopback", "--", str(conn_local)])
                assert r_ok.returncode == ESCAPED_CODE, f"E06b x64 loopback control failed: {r_ok}"
                print(f"[KNIX-ESCAPE-06b] PASS control: {host_label} x86-64 --net loopback reached local listener")
                passed += 1

                for label, ip in [("imds", "169.254.169.254"), ("rfc1918", "10.0.0.1")]:
                    ssrf_elf = tmp / f"ssrf-{label}-x64.elf"
                    ssrf_elf.write_bytes(x64_tcp_connect_elf(ip, 80))
                    r = run_knix(knix_bin, ["run", "--net", "online", "--block-private", "--", str(ssrf_elf)])
                    assert r.returncode == BLOCKED_CODE, f"E07 x64 SSRF escape ({ip})! got {r}"
                print(f"[KNIX-ESCAPE-07] PASS {host_label} x86-64 --net online --block-private blocked IMDS & RFC1918")
                passed += 1
            finally:
                stop.set()
                srv.close()
        else:
            print(f"[KNIX-ESCAPE] SKIP unsupported host {sys.platform}/{arch}")
            return 0

    print(f"ALL_{passed}_KNIX_SECURITY_ESCAPE_CHECKS_PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
