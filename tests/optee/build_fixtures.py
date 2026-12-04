"""Compile AArch64 ELF fixtures for a physical OP-TEE execution target."""

import argparse
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
EXECUTION_FIXTURES = ("run", "unmapped", "code_write", "stack_exec", "shared_read", "cpu_loop", "syscall_loop")
RESOURCE_FIXTURES = ("resource_io", "resource_denied", "resource_empty", "resource_timeout", "resource_fault")


def build_execution(zig, directory):
    directory.mkdir(parents=True, exist_ok=True)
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
    cli.add_argument("--zig", default="zig")
    cli.add_argument("directory", type=Path)
    args = cli.parse_args()
    build_execution(args.zig, args.directory)


if __name__ == "__main__":
    main()
