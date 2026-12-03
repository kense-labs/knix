"""Deterministic Linux newc initramfs writer for the VM fixtures."""

import gzip


class Initramfs:
    def __init__(self):
        self.archive = bytearray()

    def entry(self, name, content, mode, rmajor=0, rminor=0):
        label = name.encode() + b"\0"
        fields = (len(self.archive) + 1, mode, 0, 0, 1, 0, len(content),
                  0, 0, rmajor, rminor, len(label), 0)
        self.archive.extend(b"070701" + "".join(f"{value:08x}" for value in fields).encode())
        self.archive.extend(label)
        self.archive.extend(bytes(-len(self.archive) % 4))
        self.archive.extend(content)
        self.archive.extend(bytes(-len(self.archive) % 4))

    def write(self, path):
        self.entry("TRAILER!!!", b"", 0)
        with path.open("wb") as output, gzip.GzipFile(filename="", fileobj=output, mode="wb", mtime=0) as packed:
            packed.write(self.archive)
        return path
