"""Attribute Windows direct-SSH exit delays via sanitized module and call-stack sampling."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as c
from ctypes import wintypes as w
import hashlib
import json
import os
from pathlib import Path
import platform
import secrets
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests"))
from concurrency import verify_job
from runtime_inventory import pe, require

PVOID = c.c_void_p
ULONG64 = c.c_uint64
DWORD64 = c.c_uint64
EXTERNAL_PREFIX = "external-"


class UNICODE_STRING(c.Structure):
    _fields_ = [("Length", w.USHORT), ("MaximumLength", w.USHORT), ("Buffer", w.LPWSTR)]


class M128A(c.Structure):
    _fields_ = [("Low", c.c_uint64), ("High", c.c_int64)]


class CONTEXT(c.Structure):
    _fields_ = [
        ("P1Home", c.c_uint64), ("P2Home", c.c_uint64), ("P3Home", c.c_uint64),
        ("P4Home", c.c_uint64), ("P5Home", c.c_uint64), ("P6Home", c.c_uint64),
        ("ContextFlags", w.DWORD), ("MxCsr", w.DWORD),
        ("SegCs", w.WORD), ("SegDs", w.WORD), ("SegEs", w.WORD), ("SegFs", w.WORD),
        ("SegGs", w.WORD), ("SegSs", w.WORD), ("EFlags", w.DWORD),
        ("Dr0", c.c_uint64), ("Dr1", c.c_uint64), ("Dr2", c.c_uint64),
        ("Dr3", c.c_uint64), ("Dr6", c.c_uint64), ("Dr7", c.c_uint64),
        ("Rax", c.c_uint64), ("Rcx", c.c_uint64), ("Rdx", c.c_uint64), ("Rbx", c.c_uint64),
        ("Rsp", c.c_uint64), ("Rbp", c.c_uint64), ("Rsi", c.c_uint64), ("Rdi", c.c_uint64),
        ("R8", c.c_uint64), ("R9", c.c_uint64), ("R10", c.c_uint64), ("R11", c.c_uint64),
        ("R12", c.c_uint64), ("R13", c.c_uint64), ("R14", c.c_uint64), ("R15", c.c_uint64),
        ("Rip", c.c_uint64),
        ("Header", M128A * 2), ("Legacy", M128A * 8), ("Xmm", M128A * 16),
        ("Reserved", c.c_ubyte * (1232 - 512 - 26 * 16)),
    ]


class ADDRESS64(c.Structure):
    _fields_ = [("Offset", DWORD64), ("Segment", w.WORD), ("Mode", w.DWORD)]


class KDHELP64(c.Structure):
    _fields_ = [
        ("Thread", DWORD64), ("ThCallbackStack", w.DWORD), ("ThCallbackBStore", w.DWORD),
        ("NextCallback", w.DWORD), ("FramePointer", w.DWORD), ("KiCallUserMode", DWORD64),
        ("KeUserCallbackDispatcher", DWORD64), ("SystemRangeStart", DWORD64),
        ("KiUserExceptionDispatcher", DWORD64), ("StackBase", DWORD64), ("StackLimit", DWORD64),
        ("BuildVersion", w.DWORD), ("RetpolineStubFunctionTableSize", w.DWORD),
        ("RetpolineStubFunctionTable", DWORD64), ("RetpolineStubOffset", w.DWORD),
        ("RetpolineStubSize", w.DWORD), ("Reserved0", DWORD64 * 2),
    ]


class STACKFRAME64(c.Structure):
    _fields_ = [
        ("AddrPC", ADDRESS64), ("AddrReturn", ADDRESS64), ("AddrFrame", ADDRESS64),
        ("AddrStack", ADDRESS64), ("AddrBStore", ADDRESS64), ("FuncTableEntry", PVOID),
        ("Params", DWORD64 * 4), ("Far", w.BOOL), ("Virtual", w.BOOL),
        ("Reserved", DWORD64 * 3), ("KdHelp", KDHELP64),
    ]


class SYMBOL_INFO(c.Structure):
    _fields_ = [
        ("SizeOfStruct", w.ULONG), ("TypeIndex", w.ULONG), ("Reserved", ULONG64 * 2),
        ("Index", w.ULONG), ("Size", w.ULONG), ("ModBase", ULONG64), ("Flags", w.ULONG),
        ("Value", ULONG64), ("Address", ULONG64), ("Register", w.ULONG), ("Scope", w.ULONG),
        ("Tag", w.ULONG), ("NameLen", w.ULONG), ("MaxNameLen", w.ULONG),
        ("Name", c.c_char * 256),
    ]


class MODULEINFO(c.Structure):
    _fields_ = [("lpBaseOfDll", PVOID), ("SizeOfImage", w.DWORD), ("EntryPoint", PVOID)]


class THREADENTRY32(c.Structure):
    _fields_ = [
        ("dwSize", w.DWORD), ("cntUsage", w.DWORD), ("th32ThreadID", w.DWORD),
        ("th32OwnerProcessID", w.DWORD), ("tpBasePri", c.c_long),
        ("tpDeltaPri", c.c_long), ("dwFlags", w.DWORD),
    ]


def sha(data):
    return hashlib.sha256(data).hexdigest()


class WinProbe:
    """Read-only sanitized module, thread-stack and handle-type observer."""

    def __init__(self):
        self.k32 = c.WinDLL("kernel32", use_last_error=True)
        self.ntdll = c.WinDLL("ntdll", use_last_error=True)
        self.psapi = c.WinDLL("psapi", use_last_error=True)
        self.dbghelp = c.WinDLL("dbghelp", use_last_error=True)
        self.lock = threading.Lock()
        self._cache_lock = threading.Lock()
        self._hash_cache = {}

        def bind(dll, name, res, *args):
            fn = getattr(dll, name)
            fn.argtypes, fn.restype = args, res
            return fn

        self.open_proc = bind(self.k32, "OpenProcess", w.HANDLE, w.DWORD, w.BOOL, w.DWORD)
        self.open_thread = bind(self.k32, "OpenThread", w.HANDLE, w.DWORD, w.BOOL, w.DWORD)
        self.suspend = bind(self.k32, "SuspendThread", w.DWORD, w.HANDLE)
        self.resume = bind(self.k32, "ResumeThread", w.DWORD, w.HANDLE)
        self.get_ctx = bind(self.k32, "GetThreadContext", w.BOOL, w.HANDLE, PVOID)
        self.dup_handle = bind(self.k32, "DuplicateHandle", w.BOOL,
                               w.HANDLE, w.HANDLE, w.HANDLE, c.POINTER(w.HANDLE), w.DWORD, w.BOOL, w.DWORD)
        self.close = bind(self.k32, "CloseHandle", w.BOOL, w.HANDLE)
        self.cur_proc = bind(self.k32, "GetCurrentProcess", w.HANDLE)
        self.file_type = bind(self.k32, "GetFileType", w.DWORD, w.HANDLE)
        self.sys_dir = bind(self.k32, "GetSystemDirectoryW", w.UINT, w.LPWSTR, w.UINT)
        self.snap_th = bind(self.k32, "CreateToolhelp32Snapshot", w.HANDLE, w.DWORD, w.DWORD)
        self.th_first = bind(self.k32, "Thread32First", w.BOOL, w.HANDLE, c.POINTER(THREADENTRY32))
        self.th_next = bind(self.k32, "Thread32Next", w.BOOL, w.HANDLE, c.POINTER(THREADENTRY32))
        self.enum_mods = bind(self.psapi, "EnumProcessModulesEx", w.BOOL,
                              w.HANDLE, c.POINTER(w.HMODULE), w.DWORD, c.POINTER(w.DWORD), w.DWORD)
        self.mod_name = bind(self.psapi, "GetModuleFileNameExW", w.DWORD,
                             w.HANDLE, w.HMODULE, w.LPWSTR, w.DWORD)
        self.mod_info = bind(self.psapi, "GetModuleInformation", w.BOOL,
                             w.HANDLE, w.HMODULE, c.POINTER(MODULEINFO), w.DWORD)
        self.query_obj = bind(self.ntdll, "NtQueryObject", c.c_long,
                              w.HANDLE, w.ULONG, PVOID, w.ULONG, c.POINTER(w.ULONG))
        self.sym_opts = bind(self.dbghelp, "SymSetOptions", w.DWORD, w.DWORD)
        self.sym_init = bind(self.dbghelp, "SymInitialize", w.BOOL, w.HANDLE, w.LPCSTR, w.BOOL)
        self.sym_clean = bind(self.dbghelp, "SymCleanup", w.BOOL, w.HANDLE)
        self.sym_addr = bind(self.dbghelp, "SymFromAddr", w.BOOL,
                             w.HANDLE, DWORD64, c.POINTER(DWORD64), c.POINTER(SYMBOL_INFO))
        self.walk = bind(self.dbghelp, "StackWalk64", w.BOOL,
                         w.DWORD, w.HANDLE, w.HANDLE, c.POINTER(STACKFRAME64),
                         PVOID, PVOID, PVOID, PVOID, PVOID)

        buf = c.create_unicode_buffer(32768)
        n = self.sys_dir(buf, len(buf))
        require(0 < n < len(buf), "unknown system directory")
        self.system32 = Path(buf.value).resolve(strict=True)

    def _file_hash(self, path):
        with self._cache_lock:
            digest = self._hash_cache.get(path)
        if digest is None:
            digest = sha(path.read_bytes())
            with self._cache_lock:
                self._hash_cache[path] = digest
        return digest

    def _modules_for_handle(self, hp, target_path):
        mods = (w.HMODULE * 512)()
        needed = w.DWORD()
        if not self.enum_mods(hp, mods, c.sizeof(mods), c.byref(needed), 3):
            raise c.WinError(c.get_last_error())
        count, rem = divmod(needed.value, c.sizeof(w.HMODULE))
        require(0 < count <= len(mods) and not rem, "truncated module list")
        entries = []
        external = {}
        buf = c.create_unicode_buffer(32768)
        for index in range(count):
            require(0 < self.mod_name(hp, mods[index], buf, len(buf)) < len(buf), "missing module path")
            path = Path(buf.value).resolve(strict=True)
            mi = MODULEINFO()
            if not self.mod_info(hp, mods[index], c.byref(mi), c.sizeof(mi)):
                raise c.WinError(c.get_last_error())
            base = int(mi.lpBaseOfDll or mods[index])
            end = base + int(mi.SizeOfImage)
            if index == 0:
                require(path == target_path, "wrong target binary")
                entries.append((base, end, "<target>", False))
            elif path.parent == self.system32:
                entries.append((base, end, path.name.lower(), True))
            else:
                tag = EXTERNAL_PREFIX + sha(path.name.lower().encode())
                external[tag] = self._file_hash(path)
                entries.append((base, end, tag, False))
        return entries, external

    def snapshot_external(self, pid, target_path):
        hp = self.open_proc(0x0410, False, pid)
        if not hp:
            raise c.WinError(c.get_last_error())
        try:
            _, external = self._modules_for_handle(hp, target_path)
            return external
        finally:
            self.close(hp)

    def _threads(self, pid):
        snap = self.snap_th(0x4, 0)
        if snap == w.HANDLE(-1).value:
            raise c.WinError(c.get_last_error())
        try:
            te = THREADENTRY32()
            te.dwSize = c.sizeof(te)
            tids = []
            if self.th_first(snap, c.byref(te)):
                while True:
                    if te.th32OwnerProcessID == pid:
                        tids.append(te.th32ThreadID)
                    if not self.th_next(snap, c.byref(te)):
                        break
            return tids
        finally:
            self.close(snap)

    def _inspect_handle(self, hp, handle_val):
        if not handle_val:
            return None
        dup = w.HANDLE()
        if not self.dup_handle(hp, w.HANDLE(handle_val), self.cur_proc(), c.byref(dup), 0, False, 2):
            return None
        try:
            ft = self.file_type(dup)
            ft_name = {0: "UNKNOWN", 1: "DISK", 2: "CHAR", 3: "PIPE"}.get(ft, "OTHER")
            tbuf = (c.c_ubyte * 4096)()
            ret = w.ULONG()
            st = self.query_obj(dup, 2, tbuf, len(tbuf), c.byref(ret))
            obj_type = UNICODE_STRING.from_buffer(tbuf).Buffer if st == 0 else None
            info = dict(file_type=ft_name, object_type=obj_type)
            return info
        finally:
            self.close(dup)

    def sample_exit(self, pid, target_path):
        hp = self.open_proc(0x001F0FFF, False, pid)
        if not hp:
            return None
        try:
            # DbgHelp is not thread-safe; serialize stack walks only.
            with self.lock:
                tids = self._threads(pid)
                if not tids:
                    return None
                try:
                    entries, _ = self._modules_for_handle(hp, target_path)
                except OSError:
                    return None
                self.sym_opts(0x2 | 0x4)
                if not self.sym_init(hp, None, True):
                    return None
                try:
                    ht = self.open_thread(0x001FFFFF, False, tids[0])
                    if not ht:
                        return None
                    try:
                        if self.suspend(ht) == 0xFFFFFFFF:
                            return None
                        try:
                            buf = (c.c_ubyte * 2048)()
                            aligned = (c.addressof(buf) + 15) & ~15
                            ctx = CONTEXT.from_address(aligned)
                            ctx.ContextFlags = 0x10001F
                            if not self.get_ctx(ht, aligned):
                                return None
                            rcx = int(ctx.Rcx)
                            sf = STACKFRAME64()
                            sf.AddrPC.Offset, sf.AddrPC.Mode = ctx.Rip, 3
                            sf.AddrFrame.Offset, sf.AddrFrame.Mode = ctx.Rbp, 3
                            sf.AddrStack.Offset, sf.AddrStack.Mode = ctx.Rsp, 3
                            frames = []
                            for _ in range(24):
                                if not self.walk(0x8664, hp, ht, c.byref(sf), aligned, None,
                                                 self.dbghelp.SymFunctionTableAccess64,
                                                 self.dbghelp.SymGetModuleBase64, None):
                                    break
                                pc = int(sf.AddrPC.Offset)
                                if not pc:
                                    break
                                label = "<unknown>"
                                for base, end, name, is_sys in entries:
                                    if base <= pc < end:
                                        if is_sys:
                                            si = SYMBOL_INFO()
                                            si.SizeOfStruct = 88
                                            si.MaxNameLen = 255
                                            disp = DWORD64()
                                            if self.sym_addr(hp, pc, c.byref(disp), c.byref(si)):
                                                sym = si.Name.decode(errors="replace")
                                                label = f"{name}!{sym}"
                                            else:
                                                label = name
                                        else:
                                            label = name
                                        break
                                frames.append(label)
                        finally:
                            self.resume(ht)
                    finally:
                        self.close(ht)
                finally:
                    self.sym_clean(hp)
            if not frames:
                return None
            sample = dict(threads=len(tids), frames=frames)
            if frames[0] == "ntdll.dll!NtReadFile":
                handle = self._inspect_handle(hp, rcx)
                if handle is not None:
                    sample["handle"] = handle
            return sample
        finally:
            self.close(hp)


def run_controls(probe, control_path, count=3):
    samples = []
    for _ in range(count):
        proc = subprocess.Popen([str(control_path)], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            ready = proc.stdout.readline()
            require(ready.strip() == b"ready", "control did not reach ready")
            loaded = probe.snapshot_external(proc.pid, control_path)
            proc.stdin.write(b"g\n")
            proc.stdin.flush()
            proc.stdin.close()
            released = proc.stdout.readline()
            t_out = time.perf_counter()
            exit_sample = None
            try:
                proc.wait(timeout=0.35)
            except subprocess.TimeoutExpired:
                exit_sample = probe.sample_exit(proc.pid, control_path)
                proc.wait(timeout=60)
            t_end = time.perf_counter()
            rest = proc.stdout.read()
            err = proc.stderr.read()
            samples.append(dict(
                exit=proc.returncode,
                output_ok=(released.strip() == b"released" and not rest and not err),
                elapsed_after_stdout=t_end - t_out,
                loaded_external=loaded,
                exit_sample=exit_sample,
            ))
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                if stream:
                    stream.close()
    return dict(kind="control", count=count, samples=samples)


def run_batch(probe, binary, fixture, width=32, deadline=15.0):
    import psutil
    jobs = []
    descendants = []
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        start = time.perf_counter()
        try:
            for index in range(width):
                work = root / str(index)
                work.mkdir()
                source = root / f"{index}.input"
                token = secrets.token_bytes(32)
                source.write_bytes(token)
                proc = subprocess.Popen(
                    [str(binary), "run", "--timeout", "75000", "--ro", "/input", str(source),
                     "--rw", str(work), "--cwd", "/work", "--", str(fixture)],
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                jobs.append((index, proc, work, source, token))
            loaded_map = {}
            for index, proc, work, _, _ in jobs:
                while not (work / "ready").exists():
                    if proc.poll() is not None:
                        raise RuntimeError(f"job {index} exited early: {proc.returncode}")
                    if time.perf_counter() - start > 50:
                        raise TimeoutError(f"job {index} barrier timeout")
                    time.sleep(0.01)
                loaded_map[index] = probe.snapshot_external(proc.pid, binary)
                parent = psutil.Process(proc.pid)
                workers = parent.children(recursive=True)
                require(bool(workers), f"no worker for job {index}")
                descendants.extend(workers)
            ready_sec = time.perf_counter() - start

            written = {}
            results = {}

            def watch(index, proc, work, source, token):
                with proc.stdout, proc.stderr:
                    out = proc.stdout.read(len(token))
                    t_relay = time.perf_counter()
                    exit_sample = None
                    try:
                        proc.wait(timeout=1.0)
                    except subprocess.TimeoutExpired:
                        exit_sample = probe.sample_exit(proc.pid, binary)
                        proc.wait(timeout=90)
                    t_exit = time.perf_counter()
                    out += proc.stdout.read()
                    err = proc.stderr.read()
                ok = True
                try:
                    verify_job(proc, work, source, token, out, err)
                except RuntimeError:
                    ok = False
                results[index] = (proc.returncode, ok, out == token and not err, t_relay, t_exit, exit_sample)

            with ThreadPoolExecutor(width) as pool:
                futs = [pool.submit(watch, *job) for job in jobs]
                for _, _, work, _, _ in jobs:
                    (work / "go").touch()
                t_released = time.perf_counter()
                remaining = {work / "result": (index, token) for index, _, work, _, token in jobs}
                while remaining:
                    for path, (index, token) in list(remaining.items()):
                        try:
                            if path.read_bytes() == token:
                                written[index] = time.perf_counter() - t_released
                                del remaining[path]
                        except (FileNotFoundError, PermissionError):
                            pass
                    if not remaining or time.perf_counter() - t_released > deadline:
                        break
                    time.sleep(0.005)
                writeback_sec = time.perf_counter() - t_released
                for f in futs:
                    f.result()
            exit_sec = time.perf_counter() - t_released
            surviving = sum(1 for child in descendants if child.is_running())
            samples = []
            for index, _, _, _, _ in jobs:
                rc, job_ok, out_ok, t_relay, t_exit, exit_sample = results[index]
                samples.append(dict(
                    writeback=written.get(index),
                    relay=t_relay - t_released,
                    exited=t_exit - t_released,
                    exit=rc,
                    output_ok=out_ok,
                    writeback_ok=job_ok and index in written,
                    loaded_external=loaded_map[index],
                    exit_sample=exit_sample,
                ))
            late = sum(1 for s in samples if s["exited"] > deadline)
            all_ok = (late == 0 and exit_sec <= deadline and surviving == 0
                      and all(s["exit"] == 42 and s["output_ok"] and s["writeback_ok"] for s in samples))
            return dict(
                kind="batch",
                width=width,
                deadline_seconds=deadline,
                status="PASS" if all_ok else "FAIL",
                ready_seconds=ready_sec,
                writeback_seconds=writeback_sec,
                exit_seconds=exit_sec,
                surviving_descendants=surviving,
                late=late,
                samples=samples,
            )
        finally:
            for _, proc, _, _, _ in jobs:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("binary", "control", "fixture", "inventory", "report"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--width", type=int, default=32)
    args = parser.parse_args()
    if sys.platform != "win32" or c.sizeof(c.c_void_p) != 8:
        parser.error("requires 64-bit Windows Python")

    binary = args.binary.resolve(strict=True)
    control = args.control.resolve(strict=True)
    fixture = args.fixture.resolve(strict=True)
    inv_raw = args.inventory.read_bytes()
    direct = json.loads(inv_raw)
    require(direct["schema"] == 1 and direct["kind"] == "knix-direct-dependencies"
            and direct["target"] == "windows-x64", "unexpected inventory")
    bin_data = binary.read_bytes()
    entry = dict(pe(bin_data), sha256=sha(bin_data))
    require(entry == direct["files"]["knix.exe"], "controller mismatch")

    probe = WinProbe()
    header = dict(
        schema=1,
        kind="knix-windows-exit-attribution",
        system=platform.platform(),
        controller=entry["sha256"],
        direct_sha256=sha(inv_raw),
        control=sha(control.read_bytes()),
        fixture=sha(fixture.read_bytes()),
        width=args.width,
        deadline_seconds=15,
    )
    ctrl_row = run_controls(probe, control)
    batch_row = run_batch(probe, binary, fixture, width=args.width, deadline=15.0)
    with args.report.open("x") as out:
        for row in (header, ctrl_row, batch_row):
            print(json.dumps(row, sort_keys=True), file=out)
    print(batch_row["status"], f"late={batch_row['late']}/{args.width}",
          f"exit={batch_row['exit_seconds']:.3f}s")
    return int(batch_row["status"] != "PASS")


if __name__ == "__main__":
    raise SystemExit(main())
