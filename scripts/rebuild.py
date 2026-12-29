"""Rebuild a candidate in a new directory and record the exact inputs and matches."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import zipfile

from compiler_inventory import pins

ROOT = Path(__file__).resolve().parents[1]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def checksum(path):
    return digest(path.read_bytes())


def encode(obj):
    return (json.dumps(obj, sort_keys=True, indent=2) + "\n").encode()


def snapshot(work):
    paths = set()
    # Path dependencies are locked as packages, including their native
    # inputs. Also capture the assembly selected only on x86-64 hosts.
    for pattern in ("*.k", "Makefile", "k.kcl", "k.lock", "src/**/*.k", "src/k.kcl", "src/k.lock",
                    "src/platform/optee/Makefile", "src/platform/optee/**/sub.mk",
                    "scripts/*.k", "scripts/toolchain.sh", "scripts/compiler_inventory.py",
                    "scripts/linux_clock.S", "scripts/linux_clock.ld", "scripts/darwin_x64.S",
                    "scripts/package.py", "scripts/knixctl.py", "scripts/rebuild.py", "docs/candidate.md",
                    "tests/abi/*.k", "tests/fixtures/*.k", "tests/fixtures/k.kcl", "tests/fixtures/k.lock",
                    "tests/fixtures/*.c", "tests/fixtures/*.S", "tests/fixtures/*.sh", "tests/fixtures/build.py"):
        paths.update(ROOT.glob(pattern))
    inputs = {}
    for path in sorted(paths):
        key = path.relative_to(ROOT)
        target = work / key
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, target)
        inputs[key.as_posix()] = checksum(target)
    return inputs


def version(binary, flag):
    path = Path(shutil.which(str(binary)) or binary).resolve(strict=True)
    result = subprocess.check_output([path, flag], text=True, stderr=subprocess.STDOUT)
    return dict(version=result.splitlines()[0], sha256=checksum(path))


def rebuild(archive, work, zig, sample):
    contents = archive.read_bytes()
    import io
    with zipfile.ZipFile(io.BytesIO(contents)) as bundle:
        manifest = json.loads(bundle.read("manifest.json"))
        names = bundle.namelist()
        if len(set(names)) != len(names) or set(names) != set(manifest["files"]) | {"manifest.json"}:
            raise ValueError("invalid package contents")
        actual = {name: digest(bundle.read(name)) for name in manifest["files"]}
        if actual != manifest["files"]:
            raise ValueError("invalid manifest")
    target = manifest["target"]
    windows = target == "windows-x64"
    linux = target in ("linux-x64", "linux-arm64")
    machine = (platform.system(), platform.machine())
    hosts = {"linux-x64": ("Linux", "x86_64"), "linux-arm64": ("Linux", "aarch64"),
             "macos-arm64": ("Darwin", "arm64")}
    if not windows and hosts.get(target) != machine:
        raise ValueError("native rebuild host mismatch")
    if sample and not windows:
        raise ValueError("external sample only applies to cross-built Windows packages")
    inputs = snapshot(work)
    env = {**os.environ, "KNIX_USE_PINNED_TOOLCHAIN": "1"}
    env.pop("KNIX_K", None)
    for key in ("MAKEFLAGS", "MAKEFILES", "KFLAGS", "CC", "CFLAGS", "LDFLAGS"):
        env.pop(key, None)
    compiler = subprocess.check_output(["sh", "scripts/toolchain.sh"], cwd=ROOT, text=True, env=env).strip()
    tools = dict(k=version(compiler, "version"), make=version("make", "--version"),
                 python=version(sys.executable, "--version"))
    pin = pins()["/".join(machine)]
    expected = pin["name"].split("-")[1]
    if (tools["k"]["sha256"] != pin["compiler_sha256"]
            or not tools["k"]["version"].startswith(f"k {expected} ")):
        raise ValueError("unexpected K compiler or version")
    subprocess.run([compiler, "tree", "--offline", "--locked"], cwd=work, env=env, check=True)
    name = "windows-user-mode" if windows else "build"
    command = ["make", name, "K=" + compiler]
    build = work / "build"
    source = build
    if windows:
        tools["zig"] = version(zig, "version")
        if tools["zig"]["version"] != "0.16.0":
            raise ValueError("unexpected Zig version")
        command.extend(["ZIG=" + zig, "WINDOWS_LDFLAGS=-s"])
        source = build / name
    else:
        tools["cc"] = version("cc", "--version")
        if target == "linux-arm64" and env.get("KNIX_X64_CLOCK") == "1":
            for tool in ("x86_64-linux-gnu-as", "x86_64-linux-gnu-ld"):
                tools[tool] = version(tool, "--version")
    subprocess.run(command, cwd=work, env=env, check=True)
    binaries = ["knix.exe" if windows else "knix"]
    if linux:
        binaries.append("knix-bootstrap")
    matches = {file: checksum(source / file) for file in binaries}
    matches.update({"README.md": inputs["docs/candidate.md"], "knixctl.py": inputs["scripts/knixctl.py"]})
    if sample:
        mode = "external"
        matches["example.elf"] = checksum(sample)
    elif linux or windows:
        mode = "zig" if windows else "musl-gcc"
        if linux:
            tools["musl-gcc"] = version("musl-gcc", "--version")
        env.update(K=compiler, CC=zig + " cc -target x86_64-linux-musl -s" if windows else "musl-gcc")
        subprocess.run([sys.executable, "tests/fixtures/build.py", "tests/fixtures/rc_sample.k",
                        "build/example.elf"], cwd=work, env=env, check=True)
        matches["example.elf"] = checksum(build / "example.elf")
    else:
        mode = "packager-generated"
    expected = set(matches) | {"example.elf", "sbom.spdx.json"}
    if set(actual) != expected:
        raise ValueError("unexpected payload files")
    for path, value in matches.items():
        if actual[path] != value:
            raise ValueError(f"rebuild mismatch for {path}")
    return dict(schema=1, kind="knix-rebuild", target=target, commit=manifest["commit"],
                dirty=manifest["dirty"], zip_sha256=digest(contents), host=list(machine),
                tools=tools, sources=inputs, source_sha256=digest(encode(inputs)), matches=matches,
                sample=mode, sbom_sha256=actual["sbom.spdx.json"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("report", type=Path)
    parser.add_argument("--zig", default="zig")
    parser.add_argument("--sample", type=Path, help="existing external sample used by a Windows cross-build")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        record = rebuild(args.archive, Path(tmp), args.zig, args.sample)
    args.report.write_bytes(encode(record))
    print("rebuild matched", record["target"], record["zip_sha256"])
