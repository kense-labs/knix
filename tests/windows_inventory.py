"""Snapshot DLLs of our Windows controller while a real guest is at the ready barrier."""
import argparse
import ctypes
from ctypes import wintypes
import hashlib
import json
from pathlib import Path
import platform
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests"))
from concurrency import batch
from runtime_inventory import pe, require


def sha(data):
    return hashlib.sha256(data).hexdigest()


def modules(proc, binary):
    api = ctypes.WinDLL("kernel32", use_last_error=True)
    enum = api.K32EnumProcessModules
    enum.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.HMODULE), wintypes.DWORD,
                     ctypes.POINTER(wintypes.DWORD)]
    enum.restype = wintypes.BOOL
    filename = api.K32GetModuleFileNameExW
    filename.argtypes = [wintypes.HANDLE, wintypes.HMODULE, wintypes.LPWSTR, wintypes.DWORD]
    filename.restype = wintypes.DWORD
    system = api.GetSystemDirectoryW
    system.argtypes = [wintypes.LPWSTR, wintypes.UINT]
    system.restype = wintypes.UINT
    buffer = ctypes.create_unicode_buffer(32768)
    require(0 < system(buffer, len(buffer)) < len(buffer), "unknown system directory")
    directory = Path(buffer.value).resolve(strict=True)
    handles = (wintypes.HMODULE * 512)()
    size = wintypes.DWORD()
    handle = int(proc._handle)
    if not enum(handle, handles, ctypes.sizeof(handles), ctypes.byref(size)):
        raise ctypes.WinError(ctypes.get_last_error())
    count, remainder = divmod(size.value, ctypes.sizeof(wintypes.HMODULE))
    require(0 < count <= len(handles) and not remainder, "truncated module list")
    found = {}
    for index, module in enumerate(handles[:count]):
        require(0 < filename(handle, module, buffer, len(buffer)) < len(buffer), "missing module path")
        path = Path(buffer.value).resolve(strict=True)
        if index == 0:
            require(path == binary, "wrong controller")
            continue
        key = path.name.lower()
        require(key.endswith(".dll") and key not in found,
                "unexpected module or duplicate")
        found[key] = dict(sha256=sha(path.read_bytes()), system32=path.parent == directory)
    return found


def classify(entry, libraries):
    imports = set(entry["imports"])
    contracts = {name for name in imports if name.startswith(("api-ms-", "ext-ms-"))}
    require(imports - contracts <= libraries.keys(), "missing imported DLL")
    require({"kernel32.dll", "ntdll.dll", "ucrtbase.dll"} <= libraries.keys(), "incomplete startup set")
    external = {name for name, row in libraries.items() if not row["system32"]}
    require(not external & ((imports - contracts) | {"ntdll.dll", "ucrtbase.dll"}),
            "import outside System32")
    strings = set(entry["additional_dll_strings"])
    return dict(review_external=sorted(external), contracts=sorted(contracts), direct=sorted(imports - contracts),
                strings_seen=sorted(strings & libraries.keys()), strings_absent=sorted(strings - libraries.keys()),
                other_loaded=sorted(libraries.keys() - imports - strings))


def public_modules(entry, libraries):
    # Unrelated host software names and installation paths stay off the archive.
    classify(entry, libraries)
    known = set(entry["additional_dll_strings"])
    return {(name if item["system32"] or name in known else "external-" + sha(name.encode())): item
            for name, item in libraries.items()}


class Snapshot:
    def __init__(self, binary):
        self.binary = binary
        self.readers = {}
        self.written = {}

    def start(self, jobs):
        (proc, _, _, _), = jobs
        self.loaded = modules(proc, self.binary)
        require(self.loaded == modules(proc, self.binary), "changing DLL snapshot")

    @staticmethod
    def collect(proc, budget):
        return proc.communicate(timeout=budget)


def exercise(binary, fixture, inventory):
    direct = json.loads(inventory)
    require(direct["schema"] == 1 and direct["kind"] == "knix-direct-dependencies"
            and direct["target"] == "windows-x64", "unexpected inventory")
    data = binary.read_bytes()
    entry = dict(pe(data), sha256=sha(data))
    require(entry == direct["files"]["knix.exe"], "controller mismatch")
    observer = Snapshot(binary)
    with tempfile.TemporaryDirectory() as tmp:
        result = batch(Path(tmp), binary, fixture, 1, observer=observer)
    loaded = public_modules(entry, observer.loaded)
    return dict(schema=1, kind="knix-windows-controller-modules", system=platform.platform(),
                controller=entry["sha256"], direct_sha256=sha(inventory),
                fixture=sha(fixture.read_bytes()), stage=result["stage"], workers=result["workers"],
                modules=loaded, groups=classify(entry, loaded))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("binary", "fixture", "inventory", "report"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    if sys.platform != "win32" or ctypes.sizeof(ctypes.c_void_p) != 8:
        parser.error("requires 64-bit Windows Python")
    record = exercise(args.binary.resolve(strict=True), args.fixture.resolve(strict=True), args.inventory.read_bytes())
    with args.report.open("x") as out:
        print(json.dumps(record, indent=2, sort_keys=True), file=out)
