"""Read direct dependencies from the supported Knix package formats without executing them."""
import ast
import hashlib
import json
import re
import struct


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def region(data, offset, size):
    require(0 <= offset <= len(data) and 0 <= size <= len(data)-offset, "invalid binary range")
    return data[offset:offset+size]


def fields(data, offset, fmt):
    fmt = "<" + fmt
    return struct.unpack(fmt, region(data, offset, struct.calcsize(fmt)))


def string(data, offset):
    end = data.find(b"\0", offset)
    require(0 <= offset < end, "invalid dependency name")
    return data[offset:end].decode("ascii")


def mapped(ranges, address, size):
    matches = [start + address-base for base, start, length in ranges
               if 0 <= address-base and address-base+size <= length]
    require(len(matches) == 1, "unmapped or ambiguous import table")
    return matches[0]


def elf(data, machine):
    require(data[:7] == b"\x7fELF\x02\x01\x01" and fields(data, 18, "H") == (machine,), "wrong ELF target")
    table, = fields(data, 32, "Q")
    stride, count = fields(data, 54, "HH")
    require(stride == 56 and 0 < count < 65535, "unsupported program headers")
    segments = []
    dynamic = loader = None
    for i in range(count):
        kind, _, offset, addr, _, size = fields(data, table + i*stride, "IIQQQQ")
        if kind == 1:
            region(data, offset, size)
            segments.append((addr, offset, size))
        elif kind == 2:
            require(dynamic is None, "duplicate dynamic segment")
            dynamic = region(data, offset, size)
        elif kind == 3:
            require(loader is None, "duplicate interpreter")
            loader = string(region(data, offset, size), 0)
    require(segments, "no loadable segment")
    libs = []
    if dynamic is not None:
        tags = {}
        for key, value in struct.iter_unpack("<QQ", dynamic):
            if key == 0:
                break
            tags.setdefault(key, []).append(value)
        else:
            raise ValueError("unterminated ELF dynamic table")
        if 1 in tags:
            addr, = tags.get(5, ())
            length, = tags.get(10, ())
            names = region(data, mapped(segments, addr, length), length)
            libs = [string(names, off) for off in tags[1]]
    return dict(format="ELF64", machine=machine, loader=loader, imports=sorted(libs))


def pe(data):
    offset, = fields(data, 60, "I")
    require(data[:2] == b"MZ" and region(data, offset, 4) == b"PE\0\0", "invalid PE")
    machine, count, size = fields(data, offset+4, "HH12xH")
    opt = offset+24
    require(machine == 0x8664 and fields(data, opt, "H") == (0x20b,), "wrong PE target")
    require(size >= 224 and fields(data, opt+108, "I")[0] >= 14, "missing PE directories")
    require(fields(data, opt+112+13*8, "II") == (0, 0), "unsupported delay imports")
    segments = []
    for i in range(count):
        base, length, start = fields(data, opt+size+i*40+12, "III")
        region(data, start, length)
        segments.append((base, start, length))
    addr, length = fields(data, opt+120, "II")
    table = region(data, mapped(segments, addr, length), length)
    imports = []
    for i in range(0, len(table), 20):
        entry = fields(table, i, "IIIII")
        if not any(entry):
            break
        imports.append(string(data, mapped(segments, entry[3], 1)).lower())
    else:
        raise ValueError("unterminated PE import table")
    require(imports, "missing Windows imports")
    # These names may be dynamically resolved or unused. Keep them separate.
    names = {s.decode("ascii").lower() for s in re.findall(rb"[\w.-]+\.dll(?=\0)", data, re.I)}
    return dict(format="PE32+", machine=machine, imports=sorted(imports),
                additional_dll_strings=sorted(names-set(imports)))


def macho(data):
    magic, machine, _, kind, count, length = fields(data, 0, "IIIIII")
    require((magic, machine, kind) == (0xfeedfacf, 0x100000c, 2), "wrong Mach-O target")
    commands = region(data, 32, length)
    pos = 0
    loader = None
    imports = []
    for _ in range(count):
        cmd, size = fields(commands, pos, "II")
        require(size >= 8 and size % 8 == 0, "invalid load command")
        item = region(commands, pos, size)
        if cmd in (0xc, 0xe, 0x80000018, 0x8000001f, 0x20, 0x80000023):
            name = string(item, fields(item, 8, "I")[0])
            if cmd == 0xe:
                require(loader is None, "duplicate Mach-O loader")
                loader = name
            else:
                imports.append(name)
        pos += size
    require(pos == length and loader and imports, "incomplete Mach-O dependencies")
    return dict(format="Mach-O64", machine=machine, loader=loader, imports=sorted(imports))


def inventory(bundle, manifest):
    sbom = json.loads(bundle.read("sbom.spdx.json"))
    target = manifest["target"]
    files = {k: v for k, v in manifest["files"].items() if k != "sbom.spdx.json"}
    name = f'knix-{target}-{manifest["version"]}'
    identity = hashlib.sha256(json.dumps([manifest["commit"], name, files], sort_keys=True).encode()).hexdigest()
    require(sbom["spdxVersion"] == "SPDX-2.3" and sbom["name"] == name
            and sbom["documentNamespace"] == f"https://github.com/kense-labs/knix/spdx/{identity}"
            and len(sbom["files"]) == len(files), "SBOM identity mismatch")
    for i, (key, digest) in enumerate(sorted(files.items())):
        item = sbom["files"][i]
        checks = [{"algorithm": "SHA1", "checksumValue": hashlib.sha1(bundle.read(key)).hexdigest()},
                  {"algorithm": "SHA256", "checksumValue": digest}]
        require(item["fileName"] == "./"+key and item["SPDXID"] == f"SPDXRef-File-{i}"
                and item["checksums"] == checks, "SBOM file mismatch")
    require(sbom["documentDescribes"] == [r["SPDXID"] for r in sbom["files"]], "SBOM references mismatch")
    machine = 183 if target == "linux-arm64" else 62
    entries = {"example.elf": elf(bundle.read("example.elf"), machine)}
    if target == "windows-x64":
        entries["knix.exe"] = pe(bundle.read("knix.exe"))
    elif target == "macos-arm64":
        entries["knix"] = macho(bundle.read("knix"))
    else:
        for key in ("knix", "knix-bootstrap"):
            entries[key] = elf(bundle.read(key), machine)
    modules = set()
    for node in ast.walk(ast.parse(bundle.read("knixctl.py"))):
        if isinstance(node, ast.Import):
            modules.update(n.name for n in node.names)
        elif isinstance(node, ast.ImportFrom):
            modules.add("." * node.level + (node.module or ""))
    entries["knixctl.py"] = dict(format="Python", imports=sorted(modules))
    for key, entry in entries.items():
        entry["sha256"] = files[key]
    return dict(schema=1, kind="knix-direct-dependencies", target=target, commit=manifest["commit"],
                sbom_sha256=manifest["files"]["sbom.spdx.json"], files=entries)
