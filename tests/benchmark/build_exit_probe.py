"""Build a separate diagnostic executable from the verified Windows controller C."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

ORIGINAL = """    _Exit(code);
#endif
}"""
PROBE = """    if (code == 42) {
        FILETIME now;
        DWORD written;
        GetSystemTimePreciseAsFileTime(&now);
        WriteFile(GetStdHandle(STD_ERROR_HANDLE), &now, sizeof now, &written, NULL);
    }
""" + ORIGINAL


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


DETACH = """
static void NTAPI knix_measure_detach(void *module, DWORD reason, void *reserved) {
    extern volatile LONG knix_report_detach;
    if (reason == DLL_PROCESS_DETACH && knix_report_detach) {
        FILETIME now;
        DWORD written;
        GetSystemTimePreciseAsFileTime(&now);
        WriteFile(GetStdHandle(STD_ERROR_HANDLE), &now, sizeof now, &written, NULL);
    }
}
volatile LONG knix_report_detach;
__attribute__((section(".CRT$XLB"), used))
PIMAGE_TLS_CALLBACK knix_detach_callback = knix_measure_detach;
"""


DEFERRED = """
static struct {
    FILETIME before, detach;
    LARGE_INTEGER start, stop, frequency;
    FILETIME kernel_start, user_start, kernel_stop, user_stop;
} knix_interval;
static DWORD knix_origin;

void knix_start_interval(void) {
    FILETIME a, b;
    if (!QueryPerformanceFrequency(&knix_interval.frequency) ||
        !GetThreadTimes(GetCurrentThread(), &a, &b, &knix_interval.kernel_start, &knix_interval.user_start)) return;
    knix_origin = GetCurrentThreadId();
    GetSystemTimePreciseAsFileTime(&knix_interval.before);
    QueryPerformanceCounter(&knix_interval.start);
}

static void NTAPI knix_finish_interval(void *module, DWORD reason, void *reserved) {
    if (reason != DLL_PROCESS_DETACH || !knix_origin || knix_origin != GetCurrentThreadId()) return;
    FILETIME a, b;
    DWORD written;
    QueryPerformanceCounter(&knix_interval.stop);
    GetSystemTimePreciseAsFileTime(&knix_interval.detach);
    if (!GetThreadTimes(GetCurrentThread(), &a, &b, &knix_interval.kernel_stop, &knix_interval.user_stop)) return;
    WriteFile(GetStdHandle(STD_ERROR_HANDLE), &knix_interval, sizeof knix_interval, &written, NULL);
}
__attribute__((section(".CRT$XLB"), used))
PIMAGE_TLS_CALLBACK knix_interval_callback = knix_finish_interval;
"""


def instrument(source, detach=False, deferred=False):
    if source.count(ORIGINAL) != 1 or source.count("    _Exit(code);") != 1:
        raise ValueError("ambiguous runtime exit")
    if deferred:
        if detach:
            raise ValueError("select one detach protocol")
        arm = "    extern void knix_start_interval(void);\n    if (code == 42) knix_start_interval();\n"
        return source.replace(ORIGINAL, arm + ORIGINAL) + DEFERRED
    if detach:
        arm = "    extern volatile LONG knix_report_detach;\n    knix_report_detach = (code == 42);\n"
        return source.replace(ORIGINAL, arm + PROBE) + DETACH
    return source.replace(ORIGINAL, PROBE)


def build(source, output, report, zig, detach=False, deferred=False):
    release = json.loads(report.read_bytes())["packages"]["windows-x64"]
    controller = source / "knix.c"
    baseline = source / "knix.exe"
    assembly = [source / ("knix-windows-" + name + ".S") for name in ("sse", "atomic")]
    if sha(controller) != release["generated"] or sha(baseline) != release["files"]["knix.exe"]:
        raise ValueError("controller differs from release proof")
    output.mkdir(parents=True, exist_ok=False)
    code = output / "knix.c"
    code.write_bytes(instrument(controller.read_bytes().decode(), detach, deferred).encode())
    exe = output / "knix.exe"
    subprocess.run([zig, "cc", "-target", "x86_64-windows-gnu", "-O2", "-s", code, *assembly,
                    "-lws2_32", "-lbcrypt", "-o", exe], check=True)
    data = dict(schema=1, kind="knix-deferred-probe" if deferred else
                "knix-detach-probe" if detach else "knix-exit-probe",
                baseline=sha(baseline), generated=sha(controller),
                instrumented=sha(code), controller=sha(exe), builder=sha(Path(__file__)),
                assembly={p.name: sha(p) for p in assembly},
                zig=subprocess.check_output([zig, "version"], text=True).strip())
    (output / "probe.json").write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("source", "output", "report"):
        parser.add_argument(arg, type=Path)
    parser.add_argument("--zig", default="zig")
    parser.add_argument("--detach", action="store_true", help="also timestamp DLL_PROCESS_DETACH")
    parser.add_argument("--deferred", action="store_true", help="write both clocks and CPU times only at detach")
    args = parser.parse_args()
    build(args.source, args.output, args.report, args.zig, args.detach, args.deferred)
