"""Exercise the K-generated x86-64 partition image in QEMU TCG."""

import argparse
from pathlib import Path
import re
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OUT = ROOT / "build" / "partition"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("k", help="K compiler")
    parser.add_argument("--zig", default="zig")
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)

    def run(*command):
        subprocess.run(command, cwd=ROOT, check=True)

    image = OUT / "image"
    boot = OUT / "boot"
    program = OUT / "image.c"
    assembly = OUT / "portable-abi.S"
    run(args.k, "-o", program, "--standalone", "--offline", "--debug", HERE / "image.k")
    with assembly.open("wb") as generated:
        subprocess.run([args.k, "run", ROOT / "scripts" / "portable_abi.k", "--offline"],
                       stdout=generated, cwd=ROOT, check=True)
    run(args.zig, "cc", "-O2", "-pthread", program, assembly, "-lm", "-o", image)
    raw = (args.zig, "cc", "-nostdlib", "-static", "-no-pie", "-Wl,--build-id=none")
    run(*raw, "-target", "x86-linux-musl", f"-Wl,-T,{HERE / 'boot.ld'}", HERE / "boot.S", "-o", boot)
    linux = (args.zig, "cc", "-target", "x86_64-linux-musl", "-nostdlib", "-Wl,-e,_start")
    fixtures = ROOT / "tests" / "fixtures"
    interpreter = OUT / "interpreter.so"
    run(*linux, "-shared", fixtures / "interpreter.S", "-o", interpreter)

    def boot_partition(ram, registers, trace):
        return subprocess.run(
            ["qemu-system-x86_64", "-machine", "q35,accel=tcg", "-cpu", "max", "-m", "128",
             "-nic", "none", "-display", "none", "-monitor", "none", "-serial", "none", "-no-reboot",
             "-d", "int", "-D", trace,
             "-kernel", boot, "-device", f"loader,file={ram},addr=0x1000000,force-raw=on",
             "-device", f"loader,file={registers},addr=0x200000,force-raw=on",
             "-device", "isa-debug-exit,iobase=0xf4,iosize=4"],
            cwd=ROOT, timeout=10, capture_output=True, text=True,
        )

    cases = {"SYSCALL": (121, None), "DIRECT_PORT": (0, "0d e=0000"),
             "SUPERVISOR_READ": (0, "0e e=0005"), "IMAGE_WRITE": (0, "0e e=0007"),
             "STACK_EXECUTE": (0, "0e e=0015"), "INTERPRETER": (3, None),
             "ARENA_REPLY": (121, None), "ARENA_REVOKE": (0, "0e e=0007")}
    for name, (expected, exception) in cases.items():
        elf = OUT / name
        ram = OUT / f"{name}.ram"
        registers = OUT / f"{name}.registers"
        trace = OUT / f"{name}.log"
        if name == "INTERPRETER":
            run(*linux, "-no-pie", "-Wl,--dynamic-linker,/knix-test-interpreter.so",
                fixtures / "dynamic_entry.S", "-Wl,--no-as-needed", interpreter, "-o", elf)
            run(image, elf, ram, registers, interpreter)
        else:
            run(*raw, "-target", "x86_64-linux-musl", "-Wl,-e,_start", f"-D{name}", HERE / "guest.S", "-o", elf)
            fixture = {"ARENA_REVOKE": ["revoke"], "ARENA_REPLY": ["reply"]}.get(name, [])
            run(image, elf, ram, registers, *fixture)
        result = boot_partition(ram, registers, trace)
        if result.returncode != expected:
            raise SystemExit(f"{name}: exit {result.returncode}, expected {expected}\n{result.stderr}")
        if exception and not re.search(rf"v={exception} .*cpl=3", trace.read_text()):
            raise SystemExit(f"{name}: expected user-mode exception {exception} in {trace}")
        if exception:
            outcome = f"user exception {exception}"
        elif name == "INTERPRETER":
            outcome = "interpreter reached the application write syscall"
        elif name == "ARENA_REPLY":
            outcome = "returned to user mode and executed the sealed page"
        else:
            outcome = "syscall entry"
        print(f"partition {name}: {outcome}")
        if name == "ARENA_REVOKE":
            no_flush = OUT / "ARENA_NO_FLUSH.ram"
            data = bytearray(ram.read_bytes())
            # The supervisor gateway follows the root page table. Replace MOV to CR3.
            instruction = 4096 + 7
            if data[instruction:instruction + 3] != bytes.fromhex("0f22d8"):
                raise SystemExit("ARENA_REVOKE: expected the CR3 reload in the supervisor gateway")
            data[instruction:instruction + 3] = b"\x90" * 3
            no_flush.write_bytes(data)
            control_trace = OUT / "ARENA_NO_FLUSH.log"
            control = boot_partition(no_flush, registers, control_trace)
            if control.returncode == 121:
                print("partition ARENA_NO_FLUSH: test distinguished a stale writable translation")
            elif control.returncode == 0 and re.search(r"v=0e e=0007 .*cpl=3", control_trace.read_text()):
                print("partition ARENA_NO_FLUSH: emulator discarded the writable translation on return")
            else:
                raise SystemExit(f"ARENA_NO_FLUSH: expected cached write access, got {control.returncode}")


if __name__ == "__main__":
    main()
