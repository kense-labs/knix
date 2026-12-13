"""Bind Ubuntu's Python interpreter and native operator modules to their ELF dependencies."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import re
import sys

from linux_inventory import HOSTS, closure, command, elf, require, resolved, sha


def source_paths(name, version):
    require(re.fullmatch(r"\d+\.\d+\.\d+", version) and
            all(part.isidentifier() for part in name.split(".")), "invalid Python source identity")
    base = Path("/usr/lib") / ("python" + version.rsplit(".", 1)[0])
    module = base.joinpath(*name.split("."))
    return module.with_suffix(".py"), module / "__init__.py"


def collect(raw, sources=None):
    inventory = json.loads(raw)
    target, arch, machine, loader = HOSTS[platform.machine()]
    require(inventory["kind"] == "knix-operator-runtime" and inventory["target"] == target,
            "wrong operator inventory")
    executable = Path(sys.executable).resolve(strict=True)
    require(executable.parent == Path("/usr/bin") and inventory["executable_sha256"] == sha(executable.read_bytes()),
            "wrong Ubuntu interpreter")
    extension_dir = Path("/usr/lib") / ("python%d.%d" % sys.version_info[:2]) / "lib-dynload"
    extensions = {sha(p.read_bytes()): p for p in extension_dir.glob("*.so")}
    roots = {"python": executable}
    for name, item in inventory["modules"].items():
        if item["kind"] == "extension":
            path = extensions[item["sha256"]]
            require(path.name.split(".")[0] == name and name not in roots, "wrong extension")
            roots[name] = path.resolve(strict=True)

    packages, sums = {}, {}
    def owner(path):
        line, = command("/usr/bin/dpkg-query", "-S", path).splitlines()
        package, filename = line.split(": ", 1)
        require(filename == str(path), "wrong owner record")
        if package not in sums:
            status, source, version, architecture = command("/usr/bin/dpkg-query", "-W",
                "-f=${Status}|${source:Package}|${Version}|${Architecture}", package).split("|")
            require(status == "install ok installed" and source and version and architecture == arch,
                    "unexpected Ubuntu package")
            packages[package] = dict(version=version, source=source, architecture=architecture)
            records = command("/usr/bin/dpkg-query", "--control-show", package, "md5sums")
            sums[package] = {"/"+key: value for value, key in (row.split(None, 1) for row in records.splitlines())}
        content = path.read_bytes()
        require(sums[package][str(path)] == hashlib.md5(content, usedforsecurity=False).hexdigest(),
                "local package checksum mismatch")
        return package, content

    def inspect(path):
        package, content = owner(path)
        return dict(elf(content, machine), package=package, path=str(path), sha256=sha(content))

    libraries, programs = {}, {}
    for name, path in roots.items():
        root = inspect(path)
        require(root["loader"] == (loader if name == "python" else None), "wrong interpreter")
        # Only invoke the known system loader with files from verified local Ubuntu packages.
        output = command(loader, "--list", path)
        paths = {} if output.strip() == "statically linked" else resolved(output, loader)
        current = {}
        for soname, location in paths.items():
            item = inspect(Path(location))
            require(libraries.setdefault(soname, item) == item, "inconsistent library resolution")
            current[soname] = item
        closure(root, current, loader)
        programs[name] = dict(root, resolved=sorted(current))
    if sources is not None:
        sources.update(schema=1, kind="knix-operator-ubuntu-sources", target=target, files={}, notices={})
        require(inventory["python"] == platform.python_version(), "different Python version")
        for name, module in inventory["modules"].items():
            require(module["kind"] != "bytecode", "expected source instead of bytecode")
            if module["kind"] != "source":
                continue
            path, = [p for p in source_paths(name, inventory["python"]) if p.is_file()]
            require(path.resolve(strict=True) == path, "unexpected source location")
            package, data = owner(path)
            require(sha(data) == module["sha256"], "different Python source")
            sources["files"][name] = dict(path=str(path), package=package, sha256=sha(data))
    for package in list(packages):
        notice = (Path("/usr/share/doc") / package.split(":")[0] / "copyright").resolve(strict=True)
        notice_owner, data = owner(notice)
        require(packages[notice_owner]["source"] == packages[package]["source"], "different notice source")
        packages[package].update(notice=str(notice), notice_owner=notice_owner, notice_sha256=sha(data))
        if sources is not None:
            sources["notices"][sha(data)] = data.decode("utf-8")
    return dict(schema=1, kind="knix-operator-linux-elf", target=target, operator_inventory_sha256=sha(raw),
                programs=programs, libraries=libraries, packages=packages)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--sources", type=Path, help="include the Python source map and package copyright texts")
    args = parser.parse_args()
    sources = {} if args.sources else None
    result = collect(args.inventory.read_bytes(), sources)
    with args.output.open("xb") as out:
        out.write((json.dumps(result, sort_keys=True, indent=2) + "\n").encode())
    if args.sources:
        sources["native_sha256"] = sha(args.output.read_bytes())
        with args.sources.open("xb") as out:
            out.write((json.dumps(sources, sort_keys=True, indent=2) + "\n").encode())
    print(result["target"], len(result["libraries"]), "libraries", len(result["packages"]), "packages")
