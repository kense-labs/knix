"""Offline audit for sanitized Windows direct vs nested exit-delay attribution."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import statistics

from audit_phases import check, read

HEX64 = re.compile(r"^[0-9a-f]{64}$")
EXTERNAL = re.compile(r"^external-[0-9a-f]{64}$")
SYS_FRAME = re.compile(r"^[a-z0-9_.-]+\.dll(![A-Za-z0-9_@?$]+)?$")


def check_external_map(loaded, host_modules=None):
    check(isinstance(loaded, dict), "invalid loaded_external")
    for mod, digest in loaded.items():
        check(bool(EXTERNAL.fullmatch(mod)) and bool(HEX64.fullmatch(digest)), "unsanitized external module")
        if host_modules is not None:
            check(mod in host_modules and host_modules[mod]["system32"] is False
                  and host_modules[mod]["sha256"] == digest, "external module differs from host snapshot")


def check_sample_stack(sample, loaded):
    check(isinstance(sample, dict) and set(sample) <= {"threads", "frames", "handle"}, "unexpected sample fields")
    check(type(sample["threads"]) is int and sample["threads"] > 0, "invalid thread count")
    frames = sample["frames"]
    check(isinstance(frames, list) and frames, "empty stack frames")
    for frame in frames:
        check(isinstance(frame, str) and (
            frame in ("<target>", "<unknown>") or bool(EXTERNAL.fullmatch(frame)) or bool(SYS_FRAME.fullmatch(frame))
        ), "unsanitized stack frame")
    handle = sample.get("handle")
    if handle is not None:
        check(isinstance(handle, dict) and set(handle) == {"file_type", "object_type"},
              "unexpected handle fields")
        check(handle.get("file_type") in ("UNKNOWN", "DISK", "CHAR", "PIPE", "OTHER"), "invalid file type")
        check(handle.get("object_type") is None or isinstance(handle.get("object_type"), str),
              "invalid object type")

    # Classify whether this blocked exit matches:
    # ntdll!NtReadFile <- kernelbase!ReadFile <- external-<hash> <- ntdll!LdrShutdownProcess
    if frames[0] != "ntdll.dll!NtReadFile":
        return None
    try:
        read_i = frames.index("kernelbase.dll!ReadFile", 1)
        ldr_i = frames.index("ntdll.dll!LdrShutdownProcess", read_i + 1)
    except ValueError:
        return None
    between = [f for f in frames[read_i + 1:ldr_i] if EXTERNAL.fullmatch(f)]
    if not between:
        return None
    mods = set(between)
    check(len(mods) == 1, "ambiguous external module in detach stack")
    mod = next(iter(mods))
    check(mod in loaded, "stack external module not loaded in process")
    is_pipe = bool(handle and handle.get("file_type") == "PIPE" and handle.get("object_type") == "File")
    return dict(module=mod, pipe_handle=is_pipe)


def audit_run(rows, controller, direct_sha256, fixture, *, control=None, system=None, host_modules=None):
    check(len(rows) == 3, "expected header, control and batch records")
    header, ctrl, batch = rows
    check(header.get("schema") == 1 and header.get("kind") == "knix-windows-exit-attribution"
          and header.get("system", "").startswith("Windows-")
          and header.get("controller") == controller
          and header.get("direct_sha256") == direct_sha256
          and header.get("fixture") == fixture
          and bool(HEX64.fullmatch(header.get("control", "")))
          and header.get("width") == 32 and header.get("deadline_seconds") == 15,
          "invalid attribution header")
    if control is not None:
        check(header["control"] == control, "different control binary")
    if system is not None:
        check(header["system"] == system, "mixed operating systems")

    check(ctrl.get("kind") == "control" and ctrl.get("count") == 3
          and isinstance(ctrl.get("samples"), list) and len(ctrl["samples"]) == 3,
          "invalid control section")
    ctrl_mods = {}
    ctrl_attributed = {}
    ctrl_pipes = 0
    ctrl_slow = 0
    ctrl_times = []
    for s in ctrl["samples"]:
        check(s.get("exit") == 42 and s.get("output_ok") is True
              and isinstance(s.get("elapsed_after_stdout"), (int, float))
              and s["elapsed_after_stdout"] >= 0, "invalid control sample")
        check_external_map(s.get("loaded_external"), host_modules)
        for mod in s["loaded_external"]:
            ctrl_mods[mod] = ctrl_mods.get(mod, 0) + 1
        ctrl_times.append(s["elapsed_after_stdout"])
        if s["elapsed_after_stdout"] > 1.0:
            ctrl_slow += 1
        if s.get("exit_sample") is not None:
            hit = check_sample_stack(s["exit_sample"], s["loaded_external"])
            if hit is not None:
                ctrl_attributed[hit["module"]] = ctrl_attributed.get(hit["module"], 0) + 1
                ctrl_pipes += int(hit["pipe_handle"])

    check(batch.get("kind") == "batch" and batch.get("width") == 32
          and batch.get("deadline_seconds") == 15
          and isinstance(batch.get("samples"), list) and len(batch["samples"]) == 32
          and batch.get("surviving_descendants") == 0, "invalid batch section")
    batch_mods = {}
    batch_attributed = {}
    batch_pipes = 0
    batch_sampled = 0
    late = 0
    late_attributed = 0
    for s in batch["samples"]:
        check(s.get("exit") == 42 and s.get("output_ok") is True and s.get("writeback_ok") is True
              and isinstance(s.get("writeback"), (int, float)) and s["writeback"] >= 0
              and isinstance(s.get("relay"), (int, float)) and s["relay"] >= 0
              and isinstance(s.get("exited"), (int, float)) and s["exited"] >= s["relay"],
              "invalid batch sample")
        check_external_map(s.get("loaded_external"), host_modules)
        for mod in s["loaded_external"]:
            batch_mods[mod] = batch_mods.get(mod, 0) + 1
        is_late = s["exited"] > 15
        late += int(is_late)
        if s.get("exit_sample") is not None:
            batch_sampled += 1
            hit = check_sample_stack(s["exit_sample"], s["loaded_external"])
            if hit is not None:
                batch_attributed[hit["module"]] = batch_attributed.get(hit["module"], 0) + 1
                batch_pipes += int(hit["pipe_handle"])
                late_attributed += int(is_late)
        else:
            check(not is_late, "late sample missing exit stack")

    expected_status = "PASS" if late == 0 and batch["exit_seconds"] <= 15 else "FAIL"
    check(batch.get("late") == late and batch.get("status") == expected_status, "inconsistent batch verdict")
    return dict(
        system=header["system"],
        control_sha256=header["control"],
        control=dict(
            count=3,
            median_after_stdout_ms=round(statistics.median(ctrl_times) * 1000, 3),
            slow_over_1s=ctrl_slow,
            loaded_external=ctrl_mods,
            detach_read_attributed=ctrl_attributed,
            pipe_handles=ctrl_pipes,
        ),
        batch=dict(
            status=batch["status"],
            width=32,
            late=late,
            late_attributed=late_attributed,
            sampled=batch_sampled,
            max_writeback_s=round(max(s["writeback"] for s in batch["samples"]), 4),
            max_relay_s=round(max(s["relay"] for s in batch["samples"]), 4),
            max_exit_s=round(max(s["exited"] for s in batch["samples"]), 4),
            loaded_external=batch_mods,
            detach_read_attributed=batch_attributed,
            pipe_handles=batch_pipes,
        ),
    )


def compare(direct_rows, nested_rows, inventory_raw, fixture, host_snapshot=None):
    inv = json.loads(inventory_raw)
    check(inv.get("schema") == 1 and inv.get("kind") == "knix-direct-dependencies"
          and inv.get("target") == "windows-x64", "invalid direct inventory")
    controller = inv["files"]["knix.exe"]["sha256"]
    direct_sha256 = hashlib.sha256(inventory_raw).hexdigest()
    host_modules = None
    if host_snapshot is not None:
        check(host_snapshot.get("kind") == "knix-windows-controller-modules"
              and host_snapshot.get("controller") == controller, "host snapshot controller mismatch")
        host_modules = host_snapshot["modules"]

    direct = audit_run(direct_rows, controller, direct_sha256, fixture, host_modules=host_modules)
    nested = audit_run(nested_rows, controller, direct_sha256, fixture,
                       control=direct["control_sha256"], system=direct["system"], host_modules=host_modules)

    direct_ctrl_attr = set(direct["control"]["detach_read_attributed"])
    direct_batch_attr = set(direct["batch"]["detach_read_attributed"])
    nested_loaded = set(nested["control"]["loaded_external"]) | set(nested["batch"]["loaded_external"])
    causal = sorted((direct_ctrl_attr & direct_batch_attr) - nested_loaded)
    innocent = sorted(
        (set(direct["batch"]["loaded_external"]) & set(nested["batch"]["loaded_external"]))
        - direct_ctrl_attr - direct_batch_attr
    )
    overall = "PASS" if direct["batch"]["status"] == "PASS" and nested["batch"]["status"] == "PASS" else "FAIL"
    return dict(
        schema=1,
        scope="DIAGNOSTIC_ONLY",
        status=overall,
        system=direct["system"],
        controller=controller,
        direct_sha256=direct_sha256,
        control=direct["control_sha256"],
        fixture=fixture,
        causal_external_modules=causal,
        innocent_external_modules=innocent,
        runs=dict(direct=direct, nested=nested),
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("direct", type=Path)
    parser.add_argument("nested", type=Path)
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--fixture-sha256", required=True)
    parser.add_argument("--host-snapshot", type=Path)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    host = json.loads(args.host_snapshot.read_bytes()) if args.host_snapshot else None
    result = compare(read(args.direct), read(args.nested), args.inventory.read_bytes(),
                     args.fixture_sha256, host)
    text = json.dumps(result, indent=2, sort_keys=True)
    if args.out:
        with args.out.open("x") as out:
            print(text, file=out)
    print(text)
    return int(result["status"] != "PASS")


if __name__ == "__main__":
    raise SystemExit(main())
