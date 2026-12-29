"""Verify trusted native Knix build outputs against the local Ubuntu glibc installation."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import re
import subprocess

from runtime_inventory import elf, require

HOSTS = {
    "x86_64": ("linux-x64", "amd64", 62, "/lib64/ld-linux-x86-64.so.2"),
    "aarch64": ("linux-arm64", "arm64", 183, "/lib/ld-linux-aarch64.so.1"),
}
ENV = {"LC_ALL": "C", "PATH": "/usr/bin:/bin"}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def command(*args):
    result = subprocess.run(args, check=True, capture_output=True, text=True, env=ENV, timeout=15)
    require(not result.stderr, "unexpected diagnostics")
    return result.stdout


def resolved(output, loader):
    paths = {}
    for line in output.splitlines():
        # Some arm64 glibc builds also show the unnamed main executable.
        match = re.fullmatch(r"\s*(.*?)\s*\(0x[0-9a-f]+\)", line)
        require(match, "unrecognized loader output")
        item = match[1]
        if item in ("", "linux-vdso.so.1"):
            continue
        if item == loader:
            name, path = Path(loader).name, loader
        else:
            name, separator, path = item.partition(" => ")
            require(separator and Path(path).is_absolute() and name == Path(path).name,
                    "unresolved or unexpected library alias")
        require(name not in paths, "duplicate resolution")
        paths[name] = str(Path(path).resolve(strict=True))
    return paths


def closure(root, libs, loader):
    closure_for_roots([root], libs, loader)


def closure_for_roots(roots, libs, loader):
    """Require the exact union of dependencies reachable from the supplied ELFs."""
    pending, visited = list(roots), set()
    while pending:
        node = pending.pop()
        names = set(node["imports"])
        if node["loader"]:
            require(node["loader"] == loader, "unexpected interpreter")
            names.add(Path(loader).name)
        for name in names - visited:
            require(name in libs, "missing transitive dependency")
            visited.add(name)
            pending.append(libs[name])
    require(visited == libs.keys(), "unexplained loaded library")


def collect(directory, inventory):
    target, arch, machine, loader = HOSTS[platform.machine()]
    direct = json.loads(inventory)
    require(direct["target"] == target and direct["kind"] == "knix-direct-dependencies"
            and direct["schema"] == 1, "wrong direct inventory")
    package = "libc6:" + arch
    query = "/usr/bin/dpkg-query"
    info = command(query, "-W", "-f=${Status}|${source:Package}|${Version}", package)
    status, source, version = info.split("|")
    require(status == "install ok installed" and source == "glibc" and version, "unexpected libc package")
    sums = {}
    for line in command(query, "--control-show", package, "md5sums").splitlines():
        digest, path = line.split(None, 1)
        sums["/" + path] = digest

    def checked(path):
        data = Path(path).read_bytes()
        # dpkg consistency only. SHA-256 below identifies the actual bytes.
        require(path in sums and hashlib.md5(data, usedforsecurity=False).hexdigest() == sums[path],
                "file differs from installed libc package")
        return data

    canonical = str(Path(loader).resolve(strict=True))
    checked(canonical)
    notice = "/usr/share/doc/libc6/copyright"
    notice_sha = sha(checked(notice))
    roots, libs = {}, {}
    for name in ("knix", "knix-bootstrap"):
        path = (directory / name).resolve(strict=True)
        data = path.read_bytes()
        root = dict(elf(data, machine), sha256=sha(data))
        require(root == direct["files"][name] and root["loader"] == loader, "wrong executable")
        # Only run against trusted build outputs. Never take the loader command from the ELF.
        paths = resolved(command(loader, "--list", path), loader)
        require(paths.get(Path(loader).name) == canonical, "wrong resolved loader")
        current = {}
        for key, lib in paths.items():
            content = checked(lib)
            current[key] = dict(elf(content, machine), path=lib, sha256=sha(content))
        closure(root, current, loader)
        # The controller may import libm while the bootstrap only uses libc.
        # Every shared SONAME must still resolve to the very same file.
        for key, node in current.items():
            require(libs.setdefault(key, node) == node, "inconsistent library resolution")
        roots[name] = root
    return dict(schema=1, kind="knix-linux-host-elf", target=target, direct_sha256=sha(inventory),
                package=dict(name=package, source=source, version=version, notice=notice,
                             notice_sha256=notice_sha), roots=roots, libraries=libs)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("directory", "inventory", "report"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    result = collect(args.directory, args.inventory.read_bytes())
    with args.report.open("x") as report:
        print(json.dumps(result, sort_keys=True, indent=2), file=report)
