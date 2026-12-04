"""Compile fixed-storage K fixtures to Linux ELF files."""

import os
from pathlib import Path
import re
import shlex
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "tests" / "fixtures"


def build(source, executable, compiler, cc, kflags=("--offline",), *, libc=None):
    work = executable.parent / f"{executable.name}.k-build"
    work.mkdir(parents=True, exist_ok=True)
    generated = work / "fixture.c"
    subprocess.run([compiler, "-o", generated, "--header", work / "fixture.h", *kflags, source], check=True)
    version = re.search(r"^#define K_RUNTIME_VERSION (\w+)$", generated.read_text(), re.MULTILINE)
    if version is None:
        raise ValueError("The generated fixture has no K runtime version")
    (work / "runtime_version.h").write_text(f"#define KNIX_K_RUNTIME_VERSION {version[1]}\n")
    scripts = [SOURCE / "start.k", ROOT / "scripts" / "linux_abi.k"]
    fixture_abi = source.with_name(f"{source.stem}_abi.k")
    if fixture_abi.is_file():
        scripts.append(fixture_abi)
    assembly = []
    for script in scripts:
        assembly.append(work / script.with_suffix(".S").name)
        with assembly[-1].open("wb") as output:
            subprocess.run([compiler, "run", script, *kflags], stdout=output, check=True)

    if "-target" in cc:
        target = cc[cc.index("-target") + 1].split("-", 1)[0]
    else:
        target = subprocess.check_output([*cc, "-dumpmachine"], text=True).split("-", 1)[0]
    integer_only = ("-mno-sse", "-mno-sse2", "-mno-mmx") if target == "x86_64" else ("-mgeneral-regs-only",)
    obj = work / "fixture.o"
    position = "-fPIC" if libc == "dynamic" else "-fno-pic"
    subprocess.run(
        [*cc, "-O2", *integer_only, "-ffreestanding", "-ffunction-sections", "-fdata-sections", position,
         "-fno-stack-protector", "-c", generated, "-o", obj],
        check=True,
    )
    linking = ["-no-pie", "-Wl,--gc-sections,-z,max-page-size=4096"]
    if libc is None:
        linking.extend(("-nostdlib", "-static", "-Wl,-e,_start"))
    else:
        linking.append("-DKNIX_FIXTURE_LIBC")
        if libc == "static":
            linking.append("-static")
    subprocess.run([*cc, *linking, obj, *assembly, "-o", executable], check=True)
    return executable


if __name__ == "__main__":
    fixture, output, *link = sys.argv[1:]
    build(Path(fixture), Path(output), os.environ.get("K", "k"),
          shlex.split(os.environ.get("CC", "cc")), shlex.split(os.environ.get("KFLAGS", "--offline")),
          libc=link[0] if link else None)
