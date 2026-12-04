"""Run the Knix controller and real x86-64 partition code together under QEMU TCG."""

import argparse
from contextlib import ExitStack
import mmap
import os
from pathlib import Path
import re
import select
import shlex
import socket
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OUT = ROOT / "build" / "partition-workloads"
REQUEST = struct.Struct("<13Q")
RESPONSE = struct.Struct("<q7Q")
WORD = struct.Struct("<Q")
MEMORY_MIB = 192
CR3_RELOAD_SIZE = 6
FAULT_TABLE = 0x202000
FAULT_STUBS = 0x100400
FAULT_REPORT = FAULT_STUBS + 32 * 16 + 4
START, NEXT, REPLY, SET_FS, GET_CONTEXT, ENTER_CONTEXT = range(1, 7)
GP_CONTEXT_ORDER = (8, 9, 10, 11, 12, 13, 14, 15, 5, 4, 6, 1, 3, 0, 2, 7)


class Debugger:
    def __init__(self, connection):
        self.connection = connection
        self.incoming = connection.makefile("rb", buffering=0)

    def command(self, request, quantum_ms=0):
        packet = request.encode("ascii")
        self.connection.sendall(b"$" + packet + b"#" + f"{sum(packet) & 255:02x}".encode("ascii"))
        if self.incoming.read(1) != b"+":
            raise RuntimeError(f"QEMU debugger did not answer {request!r}")
        if quantum_ms and not select.select([self.connection], [], [], quantum_ms / 1000)[0]:
            self.connection.sendall(b"\x03")
        if self.incoming.read(1) != b"$":
            raise RuntimeError(f"Invalid QEMU debugger response to {request!r}")
        reply = bytearray()
        while (byte := self.incoming.read(1)) != b"#":
            if not byte:
                raise EOFError("QEMU ended during a debugger response")
            reply.extend(byte)
        if int(self.incoming.read(1) + self.incoming.read(1), 16) != sum(reply) & 255:
            raise RuntimeError("QEMU debugger response failed its checksum")
        self.connection.sendall(b"+")
        return reply.decode("ascii")

    def expect(self, request, value="OK"):
        reply = self.command(request)
        if not reply.startswith(value):
            raise RuntimeError(f"QEMU debugger request {request!r} returned {reply!r}")

    def register(self, number, value, size=8):
        self.expect(f"P{number:x}={value.to_bytes(size, 'little').hex()}")

    def read_register(self, number):
        return int.from_bytes(bytes.fromhex(self.command(f"p{number:x}")), "little")


class Partition:
    def __init__(self, resources, directory, memory, layout, log):
        (root, self.gateway, _, tss, _, entry, stack, self.flush, result_offset,
         self.syscall_save, self.context_restore, context_offset) = layout
        self.memory = memory
        self.result = root + result_offset
        self.context_mailbox = root + context_offset + 768
        self.snapshot_needed = False
        self.prepare_boot(root, tss, entry, stack, self.syscall_save)
        debugger_path = directory / "gdb"
        qemu = subprocess.Popen(
            ["qemu-system-x86_64", "-machine", "q35,accel=tcg,memory-backend=ram", "-cpu", "max",
             "-object", f"memory-backend-file,id=ram,size={MEMORY_MIB}M,mem-path={directory / 'ram'},share=on",
             "-m", str(MEMORY_MIB), "-nic", "none", "-display", "none", "-monitor", "none", "-serial", "none",
             "-no-reboot", "-S", "-gdb", f"unix:{debugger_path},server=on,wait=off", "-kernel", OUT / "boot",
             "-d", "int", "-D", log.with_suffix(".cpu.log")],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        resources.callback(stop, qemu)
        ready = time.monotonic() + 2
        while not debugger_path.exists():
            if qemu.poll() is not None:
                raise RuntimeError(qemu.stderr.read().decode())
            if time.monotonic() >= ready:
                raise TimeoutError("QEMU did not open its debug socket")
            time.sleep(0.01)
        connection = resources.enter_context(socket.socket(socket.AF_UNIX))
        connection.settimeout(4)
        connection.connect(str(debugger_path))
        self.debug = Debugger(connection)
        resources.callback(self.debug.incoming.close)
        self.debug.expect("qXfer:features:read:target.xml:0,1000", "l<?xml")
        self.debug.expect(f"Z1,{self.gateway:x},1")
        self.debug.expect(f"Z1,{FAULT_REPORT:x},1")

    def prepare_boot(self, root, tss, entry, stack, syscall_save):
        # Keep the bootstrap's supervisor mappings outside the controller's physical region.
        memory = self.memory
        next_table = 0x400000

        def leaf(address, allocate=False):
            nonlocal next_table
            table = root
            for shift in (39, 30, 21):
                slot = table + 8 * ((address >> shift) & 511)
                pointer, = WORD.unpack_from(memory, slot)
                if not pointer:
                    if not allocate:
                        raise RuntimeError("Missing test task state segment mapping")
                    pointer = next_table | 7
                    next_table += 4096
                    WORD.pack_into(memory, slot, pointer)
                table = pointer & 0x000FFFFFFFFFF000
            return table + 8 * ((address >> 12) & 511)

        nx = 1 << 63
        for address, flags in ((0x100000, 1), (0x101000, 1 | 2 | nx), (0x200000, 1 | nx), (FAULT_TABLE, 1 | nx)):
            slot = leaf(address, allocate=True)
            if WORD.unpack_from(memory, slot) != (0,):
                raise RuntimeError("The workload overlaps the test's supervisor bootstrap")
            WORD.pack_into(memory, slot, address | flags)
        tss_page, = WORD.unpack_from(memory, leaf(tss))
        # RSP0 is stored at byte four of the task state segment.
        WORD.pack_into(memory, (tss_page & 0x000FFFFFFFFFF000) + 4, 0x102000)
        for vector in range(32):
            handler = FAULT_STUBS + 16 * vector
            gate = 0xEE if vector in (3, 4) else 0x8E
            struct.pack_into("<HHBBHII", memory, FAULT_TABLE + 16 * vector,
                             handler & 0xFFFF, 0x08, 0, gate, handler >> 16, 0, 0)
        struct.pack_into("<6Q", memory, 0x200000, entry, stack, 0, 0, 1, syscall_save)

    def request(self, operation, value, pages_changed):
        if operation == NEXT:
            while True:
                stopped = self.debug.command("c", value)
                if not stopped.startswith(("T05", "T02", "S02")):
                    raise RuntimeError(f"Unexpected QEMU stop {stopped!r}")
                regs = bytes.fromhex(self.debug.command("g"))
                core = struct.unpack_from("<17QII", regs)
                if stopped.startswith("T05") or core[-1] & 3 == 3:
                    break
            rax, _, rcx, rdx, rsi, rdi, _, rsp, r8, r9, r10, r11, *_, rip, _, cs = core
            if cs & 3 == 3 and not stopped.startswith("T05"):
                self.context = (*[core[index] for index in GP_CONTEXT_ORDER], rip, core[-2])
                self.snapshot_needed = True
                self.stop_in_user_mode = True
                return (5,) + (0,) * 7
            if rip == FAULT_REPORT and cs & 3 == 0:
                saved = bytes.fromhex(self.debug.command(f"m{rsp:x},40"))
                guest_rax, vector, error_valid, error, guest_rip, guest_cs, guest_flags, guest_rsp = struct.unpack("<8Q", saved)
                if vector >= 32 or error_valid > 1 or guest_cs & 3 != 3:
                    raise RuntimeError(f"Unexpected exception frame vector={vector}, CS={guest_cs:#x}")
                registers = list(core)
                registers[0], registers[7] = guest_rax, guest_rsp
                self.context = (*[registers[index] for index in GP_CONTEXT_ORDER], guest_rip, guest_flags)
                self.snapshot_needed = True
                self.stop_in_user_mode = False
                return (3, vector, rax if vector == 14 else 0, error, error_valid, 0, 0, 0)
            if rip != self.gateway or cs & 3 or rcx >= 0x800000000000:
                raise RuntimeError(f"Unexpected partition syscall stop at RIP={rip:#x}, CS={cs:#x}, RCX={rcx:#x}")
            self.flags = (r11 & 0x240FD5) | 2
            self.context = (*[core[index] for index in GP_CONTEXT_ORDER], rcx, r11)
            return (1, rax & 0xFFFFFFFF, rdi, rsi, rdx, r10, r8, r9)
        if operation == REPLY:
            WORD.pack_into(self.memory, self.result, value)
            self.debug.register(11, self.flags)
            self.debug.register(17, 2, size=4)
            # The same gateway has a return sequence immediately after the CR3 instructions.
            self.debug.register(16, self.flush if pages_changed else self.flush + CR3_RELOAD_SIZE)
        elif operation == SET_FS:
            self.debug.register(24, value)  # FS base, following the six segment selectors.
        elif operation == GET_CONTEXT:
            if self.snapshot_needed:
                if self.stop_in_user_mode:
                    self.debug.register(18, 8, size=4)   # CS
                    self.debug.register(19, 16, size=4)  # SS
                    self.debug.register(17, 2, size=4)
                self.debug.register(16, self.syscall_save)
                self.debug.expect("c", "T05")
                rip = self.debug.read_register(16)
                cs = self.debug.read_register(18)
                if rip != self.gateway or cs & 3:
                    raise RuntimeError(f"FP snapshot stopped at unexpected RIP={rip:#x}, CS={cs:#x}")
                self.snapshot_needed = False
            fs_base = self.debug.read_register(24)
            gs_base = self.debug.read_register(25)
            struct.pack_into("<20Q", self.memory, self.context_mailbox, *self.context, fs_base, gs_base)
        elif operation == ENTER_CONTEXT:
            context = struct.unpack_from("<20Q", self.memory, self.context_mailbox)
            for index, register in enumerate(GP_CONTEXT_ORDER[:-1]):
                self.debug.register(register, context[index])
            self.debug.register(17, 2, size=4)
            self.debug.register(16, self.context_restore)
            self.debug.register(24, context[18])
            self.debug.register(25, context[19])
        else:
            raise RuntimeError(f"Unknown test transport request {operation}")
        return (0,) * 8


def stop(process):
    if process.poll() is None:
        process.kill()
    process.communicate(timeout=3)


def read_request(connection):
    request = bytearray()
    while len(request) < REQUEST.size:
        chunk = connection.recv(REQUEST.size - len(request))
        if not chunk:
            if request:
                raise EOFError("Incomplete partition transport request")
            return None
        request.extend(chunk)
    return REQUEST.unpack(request)


def check(name, command, code, output, error=b"", fault=None, preempt=False):
    log = OUT / f"{name}.log"
    with ExitStack() as resources:
        # Use a short private socket path on macOS and Linux.
        directory = Path(resources.enter_context(TemporaryDirectory(prefix="knix-qemu-", dir="/tmp")))
        ram = resources.enter_context((directory / "ram").open("w+b"))
        ram.truncate(MEMORY_MIB << 20)
        memory = resources.enter_context(mmap.mmap(ram.fileno(), 0))
        controller, worker = socket.socketpair()
        resources.enter_context(controller)
        resources.enter_context(worker)
        context = os.environ | {"KNIX_TEST_RAM_FD": str(ram.fileno()), "KNIX_TEST_CONTROLLER_FD": str(worker.fileno())}
        runner = subprocess.Popen(
            [OUT / "knix", "run", *command], env=context, pass_fds=(ram.fileno(), worker.fileno()),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        resources.callback(stop, runner)
        worker.close()
        controller.settimeout(8)
        partition = None
        observed_fault = None
        saw_preemption = False
        with log.open("w") as trace:
            while (request := read_request(controller)) is not None:
                operation, *layout = request
                if operation == START and partition is None:
                    partition = Partition(resources, directory, memory, layout, log)
                    response = (0,) * 8
                elif partition is not None:
                    response = partition.request(operation, layout[0], layout[1])
                else:
                    raise RuntimeError("Transport did not start the partition first")
                if operation == NEXT and response[0] == 3:
                    vector, address, error_code, valid = response[1:5]
                    observed_fault = (vector, error_code if valid else None)
                    print(f"fault vector={vector} address={address:#x} error={error_code:#x} valid={valid}", file=trace)
                elif operation == NEXT and response[0] == 5:
                    saw_preemption = True
                    print("preempt", file=trace)
                elif operation == NEXT:
                    print(f"syscall {response[1]} {response[2:]}", file=trace)
                elif operation == REPLY:
                    print(f"reply {layout[0]:#x} flush={bool(layout[1])}", file=trace)
                controller.sendall(RESPONSE.pack(*response))
        stdout, stderr = runner.communicate(timeout=3)
        if (runner.returncode, stdout, stderr) != (code, output, error):
            raise SystemExit(f"{name}: exit={runner.returncode} stdout={stdout!r} stderr={stderr!r}. See {log}")
        if observed_fault != fault:
            raise SystemExit(f"{name}: exception={observed_fault}, expected {fault}. See {log}")
        if preempt and not saw_preemption:
            raise SystemExit(f"{name}: expected a user-mode preemption. See {log}")
        print(f"partition workload {name}: pass")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("k", help="K compiler")
    cli.add_argument("--zig", default="zig")
    cli.add_argument("--glibc-root", type=Path, help="root containing a matching Linux x86-64 loader and libc")
    args = cli.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)

    def run(*command):
        subprocess.run(command, cwd=ROOT, check=True)

    transport = OUT / "transport.c"
    run(args.k, "-o", OUT / "knix.c", "--standalone", "--offline", HERE / "controller.k")
    run(args.k, "-o", transport, "--header", OUT / "transport.h", "--offline", HERE / "qemu_transport.k")
    version = re.search(r"^#define K_RUNTIME_VERSION (\w+)$", transport.read_text(), re.MULTILINE)
    if version is None:
        raise ValueError("The generated partition transport has no K runtime version")
    assembly = OUT / "transport-abi.S"
    with assembly.open("wb") as generated:
        subprocess.run([args.k, "run", HERE / "transport_abi.k", "--offline"], stdout=generated, cwd=ROOT, check=True)
    portable = OUT / "portable-abi.S"
    with portable.open("wb") as generated:
        subprocess.run([args.k, "run", ROOT / "scripts" / "portable_abi.k", "--offline"],
                       stdout=generated, cwd=ROOT, check=True)
    transport_obj = OUT / "transport.o"
    run(args.zig, "cc", "-O2", "-fPIC", "-Dk_init=knix_partition_init", "-Dk_exit=knix_partition_exit",
        f"-Dk_rt_start_{version[1]}=knix_partition_runtime_start", "-c", transport, "-o", transport_obj)
    run(args.zig, "cc", "-O2", "-DKNIX_PORTABLE_NO_KERNEL", OUT / "knix.c", transport_obj, assembly, portable,
        "-o", OUT / "knix")
    raw = (args.zig, "cc", "-nostdlib", "-static", "-no-pie", "-Wl,--build-id=none")
    run(*raw, "-target", "x86-linux-musl", f"-Wl,-T,{HERE / 'boot.ld'}", HERE / "boot.S", "-o", OUT / "boot")
    fixtures = ROOT / "tests" / "fixtures"

    def compile_fixture(source, executable, mode, target):
        environment = {**os.environ, "K": args.k, "KFLAGS": "--offline",
                       "CC": shlex.join((args.zig, "cc", "-target", target))}
        subprocess.run([sys.executable, fixtures / "build.py", fixtures / source, executable, mode],
                       cwd=ROOT, env=environment, check=True)

    linux = (*raw, "-target", "x86_64-linux-musl", "-Wl,-e,_start")
    for name in ("hello", "pages", "file_pages", "fault", "protected_page", "signals", "threads", "thread_exit", "futex", "futex_signal"):
        run(*linux, fixtures / f"{name}.S", "-o", OUT / name)
    data = OUT / "input"
    data.write_bytes(b"abcdef")
    check("hello", ["--", OUT / "hello", "x"], 42, b"hello from knix\n")
    check("pages", ["--", OUT / "pages"], 0, b"ok")
    check("file-pages", ["--ro", "/input", data, "--", OUT / "file_pages", "/input"],
          0, b"private file mapping passed\n")
    directories = OUT / "directories"
    compile_fixture("directories.k", directories, "static", "x86_64-linux-musl")
    directory_grants = [word for name in ("top", "sub/one", "sub/two") for word in ("--ro", f"/tree/{name}", data)]
    directory_output = b"guest directory snapshots passed\n"
    check("directories", [*directory_grants, "--", directories, "/tree", "guest"], 42, directory_output)
    check("signals", ["--", OUT / "signals"], 42, b"guest signal delivery passed\n")
    check("threads", ["--", OUT / "threads"], 42, b"guest threads and TLS passed\n", preempt=True)
    clone3 = OUT / "clone3"
    compile_fixture("clone3.k", clone3, "static", "x86_64-linux-musl")
    check("clone3", ["--", clone3], 42, b"guest clone3 threads and ABI passed\n")
    check("thread-exit", ["--", OUT / "thread_exit"], 17, b"guest group outlived its leader\n")
    check("futex", ["--", OUT / "futex"], 42, b"guest futex wait and wake passed\n")
    check("futex-interrupted", ["--", OUT / "futex_signal"], 42, b"guest futex signal passed\n")
    check("futex-restart", ["--", OUT / "futex_signal", "restart"], 42, b"guest futex signal passed\n")
    pthread_output = b"guest pthread condition and join passed\n"
    pthread_musl = OUT / "pthread-musl"
    compile_fixture("thread_condition.k", pthread_musl, "static", "x86_64-linux-musl")
    check("pthread-musl", ["--", pthread_musl], 42, pthread_output)
    robust_output = b"guest robust futex recovery passed\n"
    robust_musl = OUT / "robust-musl"
    compile_fixture("robust_mutex.k", robust_musl, "static", "x86_64-linux-musl")
    check("robust-musl", ["--", robust_musl], 42, robust_output)
    check("robust-pending-lock", ["--", robust_musl, "pending"], 42, robust_output)
    check("robust-pending-unlock", ["--", robust_musl, "unlocked"], 42, robust_output)
    for define, status, output in (("NESTED_DELIVERY", 42, b"guest signal delivery passed\n"),
                                   ("TERMINATE_SIGNAL", 143, b""),
                                   ("BAD_SIGNAL_RIP", 139, b""), ("BAD_SIGNAL_MXCSR", 139, b"")):
        program = OUT / define.lower()
        run(*linux, f"-D{define}", fixtures / "signals.S", "-o", program)
        check(program.name, ["--", program], status, output)
    check("invalid-opcode", ["--", OUT / "fault"], 132, b"", fault=(6, None))
    check("revoked-write", ["--", OUT / "protected_page"], 139, b"", fault=(14, 0x07))
    revoked = OUT / "revoked-thread-page"
    run(*linux, "-DREVOKE_ACROSS_THREADS", fixtures / "protected_page.S", "-o", revoked)
    check(revoked.name, ["--", revoked], 139, b"", fault=(14, 0x07), preempt=True)
    for define, vector, status in (("DIVIDE_ZERO", 0, 136), ("BREAKPOINT", 3, 133), ("SINGLE_STEP", 1, 133)):
        program = OUT / define.lower()
        run(*linux, f"-D{define}", fixtures / "fault.S", "-o", program)
        check(program.name, ["--", program], status, b"", fault=(vector, None))
    for define, vector, code in (("UNMAPPED", 14, 0x04), ("DIRECT_PORT", 13, 0), ("SUPERVISOR_READ", 14, 0x05),
                                 ("IMAGE_WRITE", 14, 0x07), ("STACK_EXECUTE", 14, 0x15)):
        program = OUT / define.lower()
        run(*linux, f"-D{define}", HERE / "guest.S", "-o", program)
        check(program.name, ["--", program, "x"], 139, b"", fault=(vector, code))
    for define, error, status in (("READ_BEYOND_EOF", 0x04, 135), ("WRITE_BEYOND_EOF", 0x06, 139)):
        program = OUT / define.lower()
        run(*linux, f"-D{define}", fixtures / "file_pages.S", "-o", program)
        check(program.name, ["--ro", "/input", data, "--", program, "/input"], status, b"", fault=(14, error))
    caught = (("INVALID_OPCODE", 6, None, 42), ("DIVIDE", 0, None, 42), ("PROTECTION", 13, 0, 42),
              ("UNMAPPED_PAGE", 14, 4, 42), ("REPAIR_PAGE", 14, 4, 42), ("FILE_HOLE", 14, 4, 42),
              ("MISSING_STACK", 6, None, 42), ("BLOCKED_FAULT", 6, None, 132), ("IGNORED_FAULT", 6, None, 132))
    for define, vector, error, status in caught:
        program = OUT / f"sync_{define.lower()}"
        run(*linux, f"-D{define}", fixtures / "synchronous_signals.S", "-o", program)
        command = ["--ro", "/input", data, "--", program, "/input"] if define == "FILE_HOLE" else ["--", program]
        check(program.name, command, status, b"", fault=(vector, error))
    if args.glibc_root:
        glibc = OUT / "dynamic-glibc"
        compile_fixture("tls.k", glibc, "dynamic", "x86_64-linux-gnu.2.34")
        loader = "/lib64/ld-linux-x86-64.so.2"
        libc = "/lib/x86_64-linux-gnu/libc.so.6"
        loader_grant = ["--ro", loader, args.glibc_root / loader.lstrip("/")]
        libc_grant = ["--ro", libc, args.glibc_root / libc.lstrip("/")]
        check("missing-loader", ["--", glibc], 126, b"", b"knix: guest interpreter requires a read-only file grant\n")
        check("missing-libc", [*loader_grant, "--", glibc], 127, b"")
        check("dynamic-glibc", [*loader_grant, *libc_grant, "--", glibc],
              42, b"static ELF with TLS passed\n")
        pthread_glibc = OUT / "pthread-glibc"
        compile_fixture("thread_condition.k", pthread_glibc, "dynamic", "x86_64-linux-gnu.2.34")
        check("pthread-glibc", [*loader_grant, *libc_grant, "--", pthread_glibc], 42, pthread_output)
        dirs_glibc = OUT / "directories-glibc"
        compile_fixture("directories.k", dirs_glibc, "dynamic", "x86_64-linux-gnu.2.34")
        check("directories-glibc", [*loader_grant, *libc_grant, *directory_grants, "--", dirs_glibc, "/tree", "guest"],
              42, directory_output)
        robust_glibc = OUT / "robust-glibc"
        compile_fixture("robust_mutex.k", robust_glibc, "dynamic", "x86_64-linux-gnu.2.34")
        check("robust-glibc", [*loader_grant, *libc_grant, "--", robust_glibc], 42, robust_output)


if __name__ == "__main__":
    main()
