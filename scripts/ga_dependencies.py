"""Replay native and operator dependency records from the Linux x64 qualification host."""
from pathlib import Path
import re

from delivery import encode, sha
from linux_inventory import closure, closure_for_roots, HOSTS
from runtime_inventory import require
from operator_linux import source_paths

BASE = ("linux-host.json", "operator-ubuntu.json", "operator-elf.json")
REPORTS = (*BASE, "operator-sources.json")


def validate(read, inventory):
    host, operator, native = map(read, BASE)
    target, arch, machine, loader = HOSTS["x86_64"]
    for record, kind in ((host, "knix-linux-host-elf"), (operator, "knix-operator-runtime"),
                         (native, "knix-operator-linux-elf")):
        require(record["schema"] == 1 and record["kind"] == kind and record["target"] == target,
                "unexpected host inventory")
    require(host["direct_sha256"] == operator["direct_sha256"] == sha(encode(inventory))
            and native["operator_inventory_sha256"] == sha(encode(operator)), "mixed host inventories")
    files = inventory["files"]
    require(host["roots"] == {name: files[name] for name in ("knix", "knix-bootstrap")}, "different binaries")
    closure_for_roots(host["roots"].values(), host["libraries"], loader)
    collector = Path(__file__).resolve().parents[1] / "tests/operator_inventory.py"
    require(operator["collector_sha256"] == sha(collector.read_bytes().replace(b"\r\n", b"\n"))
            and operator["operator_sha256"] == files["knixctl.py"]["sha256"], "different operator")
    modules = operator["modules"]
    startup = operator["startup"]
    require(set(files["knixctl.py"]["imports"]) <= modules.keys() and set(startup) <= modules.keys()
            and startup == sorted(set(startup)), "missing modules")
    cases = dict(check=(0, None), reject=(2, None), stale=(2, "digest_mismatch"),
                 bad_image=(126, "image_rejected"), sample=(42, "controller_exit"))
    expected = {k: dict(exit=code, phase=phase, loaded=sorted(modules.keys()-set(startup)))
                for k, (code, phase) in cases.items()}
    require(encode(operator["cases"]) == encode(expected), "incomplete operator scenarios")

    def digest(value):
        return re.fullmatch("[a-f0-9]{64}", value)

    roots = {"python": operator["executable_sha256"]}
    for name, module in modules.items():
        kind = module["kind"]
        if kind not in ("built-in", "frozen"):
            require(kind in ("source", "extension", "bytecode") and digest(module["sha256"]), "module origin")
        if kind == "extension":
            roots[name] = module["sha256"]
    programs, libs, packages = (native[k] for k in ("programs", "libraries", "packages"))
    require(roots == {k: v["sha256"] for k, v in programs.items()}, "different Python runtime")
    require(set(libs) == {key for row in programs.values() for key in row["resolved"]}, "extra libraries")
    for name, row in programs.items():
        require(row["loader"] == (loader if name == "python" else None), "unexpected interpreter")
        closure(row, {key: libs[key] for key in row["resolved"]}, loader)
    nodes = [*programs.values(), *libs.values()]
    require(set(packages) == {n["package"] for n in nodes}, "package coverage")
    for node in nodes:
        require(node["machine"] == machine and node["format"] == "ELF64" and digest(node["sha256"]),
                "unexpected host binary")
    for package in packages.values():
        require(package["architecture"] == arch and package["version"] and package["source"]
                and packages[package["notice_owner"]]["source"] == package["source"]
                and digest(package["notice_sha256"])
                and re.fullmatch(r"/usr/share/doc/[^/]+/copyright", package["notice"]), "package notice")
    libc = packages["libc6:amd64"]
    require(host["package"] == dict(name="libc6:amd64", **{k: libc[k] for k in
            ("source", "version", "notice", "notice_sha256")}), "glibc package mismatch")
    for name, lib in host["libraries"].items():
        require(libs[name] == dict(lib, package="libc6:amd64"), "glibc library mismatch")
    return dict(modules=len(modules), libraries=len(libs), packages=len(packages))


def validate_sources(read, inventory):
    operator, native, sources = map(read, REPORTS[1:])
    require(operator["target"] == native["target"] == inventory["target"]
            and operator["direct_sha256"] == sha(encode(inventory))
            and native["operator_inventory_sha256"] == sha(encode(operator)), "different operator inventories")
    require(type(sources["schema"]) is int and sources["schema"] == 1
            and sources["kind"] == "knix-operator-ubuntu-sources"
            and sources["target"] == inventory["target"]
            and sources["native_sha256"] == sha(encode(native)), "different source inventory")
    modules = operator["modules"]
    expected = {name for name, item in modules.items() if item["kind"] == "source"}
    require(expected and set(sources["files"]) == expected
            and all(item["kind"] != "bytecode" for item in modules.values()), "incomplete Python sources")
    packages = native["packages"]
    interpreter = packages[native["programs"]["python"]["package"]]
    for name, item in sources["files"].items():
        paths = source_paths(name, operator["python"])
        require(item["path"] in {str(p) for p in paths} and item["sha256"] == modules[name]["sha256"],
                "different module source " + name)
        package = packages[item["package"]]
        require((package["source"], package["version"]) == (interpreter["source"], interpreter["version"]),
                "inconsistent Python package " + name)
    notices = sources["notices"]
    require(set(notices) == {item["notice_sha256"] for item in packages.values()}, "missing or extra notices")
    for digest, text in notices.items():
        require(type(text) is str and text.strip() and sha(text.encode("utf-8")) == digest, "changed package notice")
    return dict(sources=len(expected), notices=len(notices))


def validate_complete(read, inventory):
    reports = {name: read(name) for name in REPORTS}
    counts = validate(reports.__getitem__, inventory)
    return dict(counts, **validate_sources(reports.__getitem__, inventory))


if __name__ == "__main__":
    import argparse
    import json
    import os
    import subprocess
    import sys
    import tempfile
    from delivery import inspect_payload
    from linux_inventory import collect

    tests = Path(__file__).resolve().parents[1] / "tests"
    sys.path.insert(0, str(tests))
    from package_smoke import stage

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path)
    parser.add_argument("dest", type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--development", action="store_true")
    args = parser.parse_args()
    require(os.getuid() != 0, "unprivileged builder required")
    archive, = args.package.glob("*.zip")
    _, inv = inspect_payload(archive.read_bytes(), (args.package / "rebuild.json").read_bytes(),
                             "linux-x64", args.commit, args.development)
    direct = args.package / "dependencies.json"
    require(direct.read_bytes() == encode(inv), "wrong package inventory")
    require(not args.dest.exists(), "choose a new output directory")
    with tempfile.TemporaryDirectory(dir=args.dest.parent) as scratch:
        root = Path(scratch)
        stage(args.package, root / "build")
        dest = root / "reports"
        dest.mkdir()
        host, operator, native, sources = (dest / name for name in REPORTS)
        host.write_bytes(encode(collect(root / "build", direct.read_bytes())))
        for command in ([tests / "check_linux_inventory.py", root / "build", direct, host],
                        [tests / "operator_inventory.py", args.package, operator],
                        [Path(__file__).with_name("operator_linux.py"), operator, native, "--sources", sources]):
            subprocess.run(["/usr/bin/python3", *command], check=True, timeout=300)
        print(validate_complete(lambda name: json.loads((dest / name).read_bytes()), inv))
        dest.rename(args.dest)
