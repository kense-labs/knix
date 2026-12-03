"""Build, smoke-test, measure, or collect evidence from the Knix SNP fixture."""

import argparse
import os
from pathlib import Path
import platform
import secrets
import selectors
import stat
import subprocess
import time

from initramfs import Initramfs
from run import ROOT, SOURCE, compile_runner, run

FIXTURE = ROOT / "tests" / "vm"
BUILD = ROOT / "build" / "snp-launch"
CMDLINE = "console=ttyS0 rdinit=/init panic=1 oops=panic quiet"
CPU_TYPES = ("EPYC-Milan-v1", "EPYC-Genoa-v1")
READY = b"KNIX_SNP_READY"
UNAVAILABLE = b"KNIX_SNP_UNAVAILABLE"
REPORT = b"KNIX_SNP_REPORT "


def package(out, archive, workload):
    image = Initramfs()
    for directory in ("dev", "proc"):
        image.entry(directory, b"", stat.S_IFDIR | 0o755)
    image.entry("dev/console", b"", stat.S_IFCHR | 0o600, 5, 1)
    for name in ("init", "knix", "knix-bootstrap", "unprivileged"):
        image.entry(name, (out / name).read_bytes(), stat.S_IFREG | 0o755)
    image.entry("workload", workload, stat.S_IFREG | 0o755)
    return image.write(archive)


def build(out, compiler):
    out.mkdir(parents=True, exist_ok=True)
    cc = ("zig", "cc", "-target", "x86_64-linux-musl")
    native = ("-O2", "-s", "-static")
    warnings = ("-Wall", "-Wextra", "-Werror")
    compile_runner(out, cc, native, compiler)
    run(compiler, "-o", out / "init.c", "--standalone", "--offline", FIXTURE / "snp_init.k")
    run(*cc, *native, out / "init.c", FIXTURE / "snp_init.c", ROOT / "src" / "platform" / "snp.c",
        ROOT / "src" / "platform" / "linux_file.c", "-o", out / "init")
    run(*cc, *native, *warnings, FIXTURE / "unprivileged.c", "-o", out / "unprivileged")
    run(*cc, *native, *warnings, "-no-pie", SOURCE / "static_c.c", "-o", out / "workload")
    return package(out, out / "initramfs.cpio.gz", (out / "workload").read_bytes())


def measure(tool, kernel, initrd, ovmf, cpu):
    digest = subprocess.check_output(
        [tool, "--mode", "snp", "--vmm-type", "QEMU", "--vcpus", "1", "--vcpu-type", cpu,
         "--guest-features", "0x1", "--ovmf", ovmf, "--kernel", kernel, "--initrd", initrd,
         "--append", CMDLINE, "--output-format", "hex"], text=True,
    ).strip()
    result = bytes.fromhex(digest)
    if len(result) != 48:
        raise ValueError("measurement tool did not return a 48-byte SNP launch digest")
    return result


def qemu_args(kernel, initrd, ovmf, cpu, cbitpos, reduced_phys_bits):
    args = ["qemu-system-x86_64"]
    if cpu:
        args += ["-machine", "q35,accel=kvm,confidential-guest-support=snp,memory-backend=ram,smm=off,vmport=off",
                 "-cpu", cpu, "-object", "memory-backend-memfd,id=ram,size=512M,share=true",
                 "-object", f"sev-snp-guest,id=snp,cbitpos={cbitpos},reduced-phys-bits={reduced_phys_bits},"
                 "kernel-hashes=on,policy=0x30000"]
    else:
        args += ["-machine", "q35,accel=tcg", "-cpu", "max"]
    if ovmf:
        args += ["-bios", ovmf]
    return args + ["-m", "512M", "-smp", "1", "-nodefaults", "-nic", "none", "-display", "none",
                   "-monitor", "none", "-serial", "stdio", "-no-reboot", "-kernel", kernel,
                   "-initrd", initrd, "-append", CMDLINE]


def receive(args, challenge, log):
    deadline = time.monotonic() + 120
    lines = []
    pending = bytearray()
    with log.open("wb") as console, subprocess.Popen(
        args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    ) as vm, selectors.DefaultSelector() as events:
        events.register(vm.stdout, selectors.EVENT_READ)
        try:
            while events.select(max(0, deadline - time.monotonic())):
                data = os.read(vm.stdout.fileno(), 4096)
                if not data:
                    break
                console.write(data)
                if console.tell() > 1024 * 1024:
                    raise ValueError("VM console exceeded its log limit")
                pending.extend(data)
                while b"\n" in pending:
                    line, _, pending = pending.partition(b"\n")
                    line = bytes(line).rstrip(b"\r")
                    if line == READY:
                        if READY in lines:
                            raise ValueError("VM requested a second challenge")
                        vm.stdin.write(challenge)
                        vm.stdin.flush()
                    lines.append(line)
                if time.monotonic() >= deadline:
                    raise TimeoutError("VM exceeded its boot deadline")
            if vm.wait(timeout=max(0, deadline - time.monotonic())) != 0:
                raise ValueError("QEMU failed")
        finally:
            if vm.poll() is None:
                vm.kill()
    return lines


def require_snp_host():
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise ValueError("SNP launch requires Linux x86-64 on an SNP-capable AMD host")
    for device in (Path("/dev/kvm"), Path("/dev/sev")):
        if not device.is_char_device() or not os.access(device, os.R_OK | os.W_OK):
            raise ValueError(f"SNP launch requires read/write access to {device}")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    modes = cli.add_subparsers(dest="mode", required=True)
    build_cli = modes.add_parser("build", help="cross-build the fixed workload and its initramfs")
    build_cli.add_argument("--out", type=Path, default=BUILD)
    build_cli.add_argument("--k", default=os.environ.get("KNIX_K"))
    for mode in ("smoke", "measure", "launch"):
        sub = modes.add_parser(mode)
        sub.add_argument("--kernel", type=Path, required=True)
        sub.add_argument("--initrd", type=Path, default=BUILD / "initramfs.cpio.gz")
        sub.set_defaults(ovmf=None, cpu=None, cbitpos=None, reduced_phys_bits=None)
        if mode != "smoke":
            sub.add_argument("--ovmf", type=Path, required=True)
            sub.add_argument("--cpu", choices=CPU_TYPES, required=True)
        if mode != "measure":
            sub.add_argument("--log", type=Path, default=BUILD / f"{mode}.log")
        if mode == "measure":
            sub.add_argument("--tool", default="sev-snp-measure")
            sub.add_argument("--out", type=Path, required=True)
        if mode == "launch":
            sub.add_argument("--challenge", type=Path, required=True)
            sub.add_argument("--report", type=Path, required=True)
            sub.add_argument("--cbitpos", type=int, default=51)
            sub.add_argument("--reduced-phys-bits", type=int, default=1)
    args = cli.parse_args()
    console = None
    try:
        if args.mode == "build":
            compiler = args.k or subprocess.check_output(
                ["sh", ROOT / "scripts" / "toolchain.sh"], cwd=ROOT, text=True,
            ).strip()
            compiler = Path(compiler).resolve(strict=True) if os.sep in compiler else compiler
            print(build(args.out.resolve(), compiler))
            return
        if args.mode == "measure":
            digest = measure(args.tool, args.kernel, args.initrd, args.ovmf, args.cpu)
            with args.out.open("xb") as output:
                output.write(digest)
            print(digest.hex())
            return

        smoke = args.mode == "smoke"
        if not smoke:
            require_snp_host()
            if args.report.exists():
                raise ValueError("report destination already exists")
        challenge = secrets.token_bytes(64) if smoke else args.challenge.read_bytes()
        if len(challenge) != 64:
            raise ValueError("expected an external 64-byte verifier challenge")
        qemu = qemu_args(args.kernel.resolve(strict=True), args.initrd.resolve(strict=True),
                         args.ovmf.resolve(strict=True) if args.ovmf else None,
                         args.cpu, args.cbitpos, args.reduced_phys_bits)
        args.log.parent.mkdir(parents=True, exist_ok=True)
        console = args.log
        lines = receive(qemu, challenge.hex().encode("ascii") + b"\n", args.log)
        reports = [line[len(REPORT):] for line in lines if line.startswith(REPORT)]
        if READY not in lines or any(line.startswith(b"KNIX_SNP_FAIL ") for line in lines):
            raise ValueError("guest workload or report request failed")
        if smoke:
            if lines.count(UNAVAILABLE) != 1 or reports:
                raise ValueError("ordinary VM did not reject report collection")
            print(f"Knix workload and absent SNP device passed in the ordinary VM ({args.log})")
        else:
            if UNAVAILABLE in lines or len(reports) != 1 or len(reports[0]) != 0x4a0 * 2:
                raise ValueError("expected one firmware report from the SNP VM")
            report = bytes.fromhex(reports[0].decode("ascii"))
            if len(report) != 0x4a0:
                raise ValueError("invalid firmware report encoding")
            with args.report.open("xb") as output:
                output.write(report)
            print(f"Collected raw SNP report for independent verification ({args.report})")
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        cli.exit(1, f"{error}\n" + (f"VM console {console}\n" if console else ""))


if __name__ == "__main__":
    main()
