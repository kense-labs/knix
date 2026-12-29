"""Match trusted Knix dyld traces against Mach-O metadata from this host's shared cache."""
import argparse
import ctypes as c
import hashlib
import json
from pathlib import Path
import platform
import re
import subprocess
import tempfile
import uuid

from runtime_inventory import fields, macho, region, require, string


SYSTEM_IMAGE = re.compile(
    r"(?:/usr/lib/(?:[\w.-]+/)*[\w.+-]+\.dylib|"
    r"/System/Library/(?:Frameworks|PrivateFrameworks)/"
    r"[\w.-]+\.framework/(?:[\w.-]+/)*[\w.+-]+)"
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def image(data, kind):
    magic, arch, _, filetype, count, length = fields(data, 0, "IIIIII")
    require((magic, arch, filetype) == (0xfeedfacf, 0x100000c, kind), "wrong image type")
    commands = region(data, 32, length)
    pos, identity, install = 0, None, None
    imports, weak = [], []
    for _ in range(count):
        cmd, size = fields(commands, pos, "II")
        require(size >= 8 and size % 8 == 0, "invalid command")
        item = region(commands, pos, size)
        if cmd == 0x1b:
            require(size == 24 and identity is None, "bad UUID")
            identity = str(uuid.UUID(bytes=item[8:])).upper()
        if cmd in (0xc, 0xd, 0x80000018, 0x8000001f, 0x20, 0x80000023):
            offset, stamp, version, _ = fields(item, 8, "IIII")
            require(offset >= 24, "bad library name offset")
            name = string(item, offset)
            if cmd == 0xd:
                require(install is None, "duplicate install name")
                install = dict(name=name, version=f"{version >> 16}.{version >> 8 & 255}.{version & 255}")
            else:
                flags = 0
                if stamp == 0x1a741800:
                    require(offset == 28, "bad dylib use command")
                    flags, = fields(item, 24, "I")
                if cmd == 0x80000018 or flags & 1:
                    weak.append(name)
                imports.append(name)
        pos += size
    require(pos == length and identity and (install is not None) == (kind == 6), "incomplete image")
    return dict(uuid=identity, imports=sorted(imports), weak=sorted(weak), install=install)


def trace(text, binary, identity):
    paths, process = {}, None
    transitions = set()
    for line in text.splitlines():
        # Recent dyld versions also report changes to the delayed-load list.
        # Such a transition has no UUID or image path and cannot establish a load.
        change = re.fullmatch(r"dyld\[(\d+)\]: move (?:loaded to delayed|delayed to loaded): "
                              r"[A-Za-z0-9_][A-Za-z0-9_+.-]*", line)
        if change:
            transitions.add(change[1])
            continue
        match = re.fullmatch(r"dyld\[(\d+)\]: <([0-9a-fA-F-]{36})> (.+)", line)
        require(match, f"unexpected dyld output: {line}")
        pid, raw, name = match.groups()
        value = str(uuid.UUID(raw)).upper()
        if process is None:
            require(name == str(binary) and value == identity, "wrong traced controller")
            process = pid
        else:
            require(pid == process and SYSTEM_IMAGE.fullmatch(name)
                    and ".." not in Path(name).parts and name not in paths,
                    f"unexpected loaded image: pid={pid} expected={process} name={name}")
            paths[name] = value
    require(paths, "missing dyld trace")
    require(transitions <= {process}, "unexpected dyld transition process")
    return paths


def load_missing(paths, loaded, in_cache, open_image):
    # The controller can use frameworks that the Python interpreter never
    # loads. Only open traced system images confirmed by the host dyld cache.
    missing = sorted(paths.keys() - loaded)
    for name in missing:
        require(SYSTEM_IMAGE.fullmatch(name) and ".." not in Path(name).parts
                and in_cache(name.encode()), f"not a system cache image: {name}")
    return [open_image(name) for name in missing]


def cached(paths):
    dyld = c.CDLL(None)
    dyld._dyld_image_count.restype = c.c_uint32
    dyld._dyld_get_image_name.restype = c.c_char_p
    dyld._dyld_get_image_header.restype = c.c_void_p
    dyld._dyld_shared_cache_contains_path.argtypes = [c.c_char_p]
    dyld._dyld_shared_cache_contains_path.restype = c.c_bool
    dyld._dyld_get_shared_cache_uuid.restype = c.c_bool
    cache = c.create_string_buffer(16)
    require(dyld._dyld_get_shared_cache_uuid(cache), "no shared cache")
    loaded = {raw.decode() for i in range(dyld._dyld_image_count())
              if (raw := dyld._dyld_get_image_name(i))}
    # Retain the handles until the second enumeration and all UUID checks finish.
    handles = load_missing(paths, loaded, dyld._dyld_shared_cache_contains_path, c.CDLL)
    libraries = {}
    for i in range(dyld._dyld_image_count()):
        raw = dyld._dyld_get_image_name(i)
        if not raw or raw.decode() not in paths:
            continue
        name = raw.decode()
        require(name not in libraries and dyld._dyld_shared_cache_contains_path(raw), "not a cache image")
        ptr = dyld._dyld_get_image_header(i)
        require(ptr, "missing header")
        header = c.string_at(ptr, 32)
        size, = fields(header, 20, "I")
        require(size <= 1024 * 1024, "oversized header")
        row = image(header + c.string_at(ptr + 32, size), 6)
        require(row["uuid"] == paths[name] and row["install"]["name"] == name,
                f"cache identity mismatch: {name}")
        libraries[name] = row
    require(libraries.keys() == paths.keys(), f"incomplete cache inventory: {sorted(paths.keys() - libraries.keys())}")
    del handles
    return str(uuid.UUID(bytes=cache.raw)).upper(), libraries


def closure(root, libraries):
    absent = {}
    for name, row in libraries.items():
        require(set(row["weak"]) <= set(row["imports"]), "unknown weak reference")
        missing = set(row["imports"]) - libraries.keys()
        require(missing <= set(row["weak"]), "missing required library")
        if missing:
            absent[name] = sorted(missing)
    pending, visited = list(root["imports"]), set()
    while pending:
        name = pending.pop()
        if name not in visited:
            require(name in libraries, "missing direct library")
            visited.add(name)
            pending.extend(set(libraries[name]["imports"]) & libraries.keys())
    return dict(reachable=sorted(visited), observed_only=sorted(libraries.keys()-visited),
                unloaded_weak=absent)


def collect(binary, sample, raw):
    direct = json.loads(raw)
    require(direct["target"] == "macos-arm64" and direct["schema"] == 1
            and direct["kind"] == "knix-direct-dependencies", "wrong inventory")
    binary = binary.resolve(strict=True)
    data = binary.read_bytes()
    root = dict(macho(data), sha256=sha(data))
    require(root == direct["files"]["knix"] and root["loader"] == "/usr/lib/dyld", "wrong executable")
    require(sha(sample.read_bytes()) == direct["files"]["example.elf"]["sha256"], "wrong sample")
    info = image(data, 2)
    require(info["imports"] == root["imports"], "different direct imports")
    with tempfile.TemporaryDirectory() as tmp:
        bad = Path(tmp) / "invalid.elf"
        bad.write_bytes(b"invalid ELF" * 16)
        traces = {}
        for label, args, code in (("version", ["version", "--json"], 0),
                                  ("sample", ["inspect", "--json", sample], 0),
                                  ("reject", ["inspect", "--json", bad], 2)):
            child = subprocess.run([binary, *args], env={"PATH": "/usr/bin:/bin", "DYLD_PRINT_LIBRARIES": "1"},
                                   capture_output=True, text=True, timeout=15)
            result = json.loads(child.stdout)
            require(child.returncode == code and result["schema"] == 1, "wrong outcome")
            if label == "version":
                require(result["name"] == "knix", "wrong version output")
            elif label == "sample":
                require(result["machine"] == 62 and result["segments"] == 1, "wrong sample output")
            else:
                require(result == dict(schema=1, error="elf_rejected", code=1), "wrong rejection")
            traces[label] = trace(child.stderr, binary, info["uuid"])
    require(traces["version"] == traces["sample"] == traces["reject"], "different image sets")
    cache, libs = cached(traces["version"])
    graph = closure(root, libs)
    return dict(schema=1, kind="knix-macos-dyld", target=direct["target"], direct_sha256=sha(raw),
                os_build=subprocess.check_output(["/usr/bin/sw_vers", "-buildVersion"], text=True).strip(),
                shared_cache_uuid=cache, controller=root["sha256"], uuid=info["uuid"], libraries=libs, graph=graph,
                cases={k: sha(json.dumps(v, sort_keys=True).encode()) for k, v in traces.items()})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("binary", "sample", "inventory", "report"):
        parser.add_argument(arg, type=Path)
    args = parser.parse_args()
    if (platform.system(), platform.machine()) != ("Darwin", "arm64"):
        parser.error("requires macOS ARM64")
    report = collect(args.binary, args.sample, args.inventory.read_bytes())
    with args.report.open("x") as out:
        print(json.dumps(report, sort_keys=True, indent=2), file=out)
    print("verified", len(report["libraries"]), "cached libraries")
