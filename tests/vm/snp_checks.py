"""Exercise SNP fixture admission and the measured workload boundary."""

import argparse
from pathlib import Path

from snp_launch import BUILD, CPU_TYPES, READY, REPORT, UNAVAILABLE, measure, package, qemu_args, receive


def check(condition, name):
    if not condition:
        raise SystemExit(f"SNP check failed: {name}")
    print(f"SNP {name}: pass")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--kernel", type=Path, required=True)
    cli.add_argument("--build-dir", type=Path, default=BUILD)
    cli.add_argument("--ovmf", type=Path, help="also calculate and compare offline SNP launch digests")
    cli.add_argument("--cpu", choices=CPU_TYPES, default=CPU_TYPES[0])
    cli.add_argument("--tool", default="sev-snp-measure")
    args = cli.parse_args()
    out = args.build_dir
    image = out / "initramfs.cpio.gz"
    workload = (out / "workload").read_bytes()
    rebuilt = package(out, out / "rebuilt.cpio.gz", workload)
    check(image.read_bytes() == rebuilt.read_bytes(), "repackaged initramfs matches")

    qemu = qemu_args(args.kernel, image, None, None, None, None)
    lines = receive(qemu, b"x" * 128 + b"\n", out / "bad-challenge.log")
    check(READY in lines and b"KNIX_SNP_FAIL invalid challenge" in lines and UNAVAILABLE not in lines
          and not any(line.startswith(REPORT) for line in lines), "malformed challenge rejected")

    invalid = package(out, out / "bad-workload.cpio.gz", b"\x7fELF")
    qemu = qemu_args(args.kernel, invalid, None, None, None, None)
    lines = receive(qemu, b"00" * 64 + b"\n", out / "bad-workload.log")
    check(READY not in lines and b"KNIX_SNP_FAIL Knix workload failed" in lines
          and not any(line.startswith(REPORT) for line in lines), "failed workload cannot request a report")

    if args.ovmf:
        text = b"static ELF with TLS passed"
        check(workload.count(text) == 1, "original workload marker exists exactly once")
        changed = workload.replace(text, b"static ELF with TLS PASSED")
        altered = package(out, out / "altered-workload.cpio.gz", changed)
        reference = measure(args.tool, args.kernel, image, args.ovmf, args.cpu)
        check(reference == measure(args.tool, args.kernel, rebuilt, args.ovmf, args.cpu),
              "reference measurement is reproducible")
        check(reference != measure(args.tool, args.kernel, altered, args.ovmf, args.cpu),
              "changing the workload changes the launch measurement")


if __name__ == "__main__":
    main()
