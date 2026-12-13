"""Audit a pinned K distribution and index its bundled license and notice files."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import tarfile


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pins():
    source = Path(__file__).with_name("toolchain.sh").read_text()
    version, = re.findall(r"^version=([0-9.]+)$", source, re.M)
    variants = re.findall(r"^ +([\w]+/[\w]+)\)\n +target=([\w-]+)\n +compiler_digest=([a-f0-9]{64})\n"
                          r" +digest=([a-f0-9]{64})$", source, re.M)
    if len(variants) != 3:
        raise ValueError("missing toolchain pins")
    return {host: dict(name=f"klang-v{version}-{target}", compiler_sha256=exe, archive_sha256=archive)
            for host, target, exe, archive in variants}


def audit(path):
    raw = path.read_bytes()
    digest = sha(raw)
    match = [(host, info) for host, info in pins().items() if info["archive_sha256"] == digest]
    if len(match) != 1:
        raise ValueError("unknown compiler archive")
    host, info = match[0]
    notices = {}
    executable = None
    prefix = info["name"] + "/"
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
        for entry in archive:
            if not entry.isfile() or not entry.name.startswith(prefix):
                continue
            name = entry.name[len(prefix):]
            if name == "k":
                executable = sha(archive.extractfile(entry).read())
            elif re.search("licen[sc]|notice|copying|copyright", Path(name).name, re.I):
                notices[name] = sha(archive.extractfile(entry).read())
    if info["compiler_sha256"] != executable or not {"LICENSE", "NOTICE"}.issubset(notices):
        raise ValueError("unexpected compiler or missing notice")
    return dict(host=host, notices=notices, **info)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archives", nargs="+", type=Path)
    args = parser.parse_args()
    entries = [audit(path) for path in args.archives]
    print(json.dumps({row["host"]: row for row in entries}, sort_keys=True, indent=2))
