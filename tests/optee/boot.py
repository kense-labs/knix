"""Build a non-secure probe and check the OP-TEE ABI over the QEMU secure monitor."""

import argparse
import os
from pathlib import Path
import re
import subprocess

HERE = Path(__file__).resolve().parent
OUT = HERE.parents[1] / "build" / "optee"
FIP_OFFSET = 256 * 1024
EXECUTION_FIXTURES = ("run", "unmapped", "code_write", "stack_exec", "shared_read", "cpu_loop", "syscall_loop")
RESOURCE_FIXTURES = ("resource_io", "resource_denied", "resource_empty", "resource_timeout", "resource_fault")


def build_execution(zig):
    directory = OUT / "runner"
    directory.mkdir(exist_ok=True)
    embedded = ['.section .rodata,"a"', ".balign 8", ".global knix_tee_fixture_payload",
                "knix_tee_fixture_payload:"]
    records = []
    for name in (*EXECUTION_FIXTURES, *RESOURCE_FIXTURES):
        image = directory / f"{name}.elf"
        source = "execution_guest.S" if name in EXECUTION_FIXTURES else "resource_guest.S"
        subprocess.run([zig, "cc", "-target", "aarch64-linux-musl", "-nostdlib", "-fPIE", "-pie",
                        "-Wl,--no-dynamic-linker", "-Wl,--build-id=none", "-Wl,-e,_start",
                        f"-DTEST_{name.upper()}", HERE / source, "-o", image], check=True)
        if name in EXECUTION_FIXTURES:
            symbol = f".Lguest_{name}"
            embedded.extend([".balign 8", f"{symbol}_start:",
                             f'.incbin "{image.name}"', f"{symbol}_end:"])
            records.append(f".xword {symbol}_start - knix_tee_fixture_payload, "
                           f"{symbol}_end - knix_tee_fixture_payload, {int(name == 'shared_read')}")
    embedded.extend([".balign 8", ".global knix_tee_fixture_records, knix_tee_fixture_records_end",
                     "knix_tee_fixture_records:", *records, "knix_tee_fixture_records_end:"])
    embedded.extend(['.section .note.GNU-stack,"",%progbits', ""])
    (directory / "embedded.S").write_text("\n".join(embedded))


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("firmware", type=Path, nargs="?", help="TF-A output with bl1.bin and fip.bin")
    cli.add_argument("--zig", default="zig", help="Zig compiler for the BL33 probe")
    cli.add_argument("--k", default=os.environ.get("KNIX_K"), help="K compiler for the BL33 probe")
    mode = cli.add_mutually_exclusive_group()
    mode.add_argument("--admission", action="store_true", help="include or verify the trusted ELF admission test")
    mode.add_argument("--execution", action="store_true", help="include or verify admission and secure guest execution")
    args = cli.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    if args.firmware is None:
        probe = "execution" if args.execution else "admission" if args.admission else "probe"
        sources = [HERE / "probe.S"]
        if args.admission or args.execution:
            fixture = OUT / "hello-arm64"
            subprocess.run([args.zig, "cc", "-target", "aarch64-linux-musl", "-nostdlib", "-static", "-no-pie",
                            "-Wl,-e,_start", HERE.parent / "fixtures" / "hello_arm64.S", "-o", fixture], check=True)
            compiler = args.k or subprocess.check_output(["sh", HERE.parents[1] / "scripts" / "toolchain.sh"],
                                                         text=True).strip()
            generated = OUT / "admission_probe.c"
            assembly = OUT / "admission_probe.S"
            obj = OUT / "admission_probe.o"
            subprocess.run([compiler, "-o", generated, "--header", OUT / "admission_probe.h", "--offline",
                            HERE / "admission_probe.k"], check=True)
            version = re.search(r"^#define K_RUNTIME_VERSION (\w+)$", generated.read_text(), re.MULTILINE)
            if version is None:
                cli.error("The generated admission probe has no K runtime version")
            with assembly.open("wb") as native:
                subprocess.run([compiler, "run", HERE / "probe_abi.k", "--offline"], stdout=native, check=True)
            subprocess.run([args.zig, "cc", "-target", "aarch64-linux-musl", "-O2", "-ffreestanding", "-fno-pic",
                            "-fno-stack-protector", "-ffunction-sections", "-fdata-sections", "-mstrict-align",
                            "-mcpu=generic-neon-fp_armv8", "-c", generated, "-o", obj], check=True)
            sources.extend([f'-DKNIX_FIXTURE="{fixture}"', "-DKNIX_ADMISSION", f"-DKNIX_PROBE_K_VERSION={version[1]}",
                            obj, assembly])
        if args.execution:
            build_execution(args.zig)
            sources.extend(["-DKNIX_EXECUTION",
                            f'-DKNIX_RUN_IMAGE="{OUT / "runner" / "run.elf"}"',
                            f'-DKNIX_LOOP_IMAGE="{OUT / "runner" / "cpu_loop.elf"}"'])
            for name in RESOURCE_FIXTURES:
                image = OUT / "runner" / f"{name}.elf"
                sources.append(f'-DKNIX_{name.upper()}="{image}"')
        elf = OUT / f"{probe}.elf"
        binary = OUT / f"{probe}.bin"
        subprocess.run([args.zig, "cc", "-target", "aarch64-freestanding-none", "-nostdlib", "-static", "-O2",
                        "-ffreestanding", "-mcpu=generic-neon-fp_armv8", "-mstrict-align", "-Wl,--build-id=none,--gc-sections",
                        f"-Wl,-T,{HERE / 'probe.ld'}",
                        *sources, "-o", elf], check=True)
        subprocess.run([args.zig, "objcopy", "-O", "binary", "-j", ".text", elf, binary], check=True)
        print(binary)
        return

    bl1 = (args.firmware / "bl1.bin").read_bytes()
    fip = (args.firmware / "fip.bin").read_bytes()
    if not bl1 or not fip or len(bl1) > FIP_OFFSET:
        cli.error("firmware images do not fit the QEMU flash layout")
    flash = OUT / "flash.bin"
    flash.write_bytes(bl1.ljust(FIP_OFFSET, b"\0") + fip)
    normal_log = OUT / "console.log"
    secure_log = OUT / "secure.log"
    try:
        with normal_log.open("w") as log:
            result = subprocess.run(
                ["qemu-system-aarch64", "-machine", "virt,secure=on,gic-version=3,accel=tcg",
                 "-cpu", "cortex-a57", "-smp", "2", "-m", "1024", "-nic", "none", "-display", "none",
                 "-monitor", "none", "-serial", "stdio", "-serial", f"file:{secure_log}", "-bios", flash,
                 "-no-reboot"],
                stdout=log, stderr=subprocess.STDOUT, timeout=30,
            )
    except subprocess.TimeoutExpired:
        raise SystemExit(f"OP-TEE boot timed out. Console logs are in {OUT}") from None
    output = normal_log.read_text(errors="replace")
    print(output, end="")
    expected = ("KNIX_OPTEE_EXECUTION_PASS" if args.execution else
                "KNIX_OPTEE_ADMISSION_PASS" if args.admission else "KNIX_OPTEE_ABI_PASS")
    if result.returncode != 0 or expected not in output or re.search(r"KNIX_OPTEE_[A-Z]+_FAIL", output):
        raise SystemExit(f"OP-TEE ABI check failed. Console logs are in {OUT}")


if __name__ == "__main__":
    main()
