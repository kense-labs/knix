"""Time a separate diagnostic build from a specific verified Linux controller."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess

# Insertion points before lines in this exact generated translation unit.
SOURCE = "91a245270a1620d8b4c76307c6b3bd7376a1578670105823d055a36ffcff8467"
MARKS = {
    "main": (128204, "k_program_init("),
    "streams": (18602, "t237 = knix_run_run_with_standard_streams_"),
    "launch": (21571, "t355 = knix_run_launch_"),
    "plan": (27052, "t21 = knix_program_plan_program_with_"),
    "stack": (27074, "plan_g = program_g.plan_g;"),
    "child": (27391, "t160 = knix_run_start_traced_"),
    "initialize": (27567, "t236 = knix_run_execute_"),
    "dispatch": (35564, "for (;;)"),
    "cleanup": (47911, "t4048 = process_g.status_g;"),
    "return": (18603, "t219 = t237;"),
}


DETAIL = dict(MARKS)
DETAIL.update(spawn=(29194, "t38 = knix_linux_startup_spawn_"),
              copy=(29576, "a1_knix_linux_startup_Startup_"),
              fork=(29674, "t58 = fork();"),
              wait_child=(29705, "(*fast_map_g) = mapped_g;"),
              ready=(29202, "result_g = t40;"))
# Source order differs from execution order across function calls.
DETAIL = {key: DETAIL[key] for key in (*list(MARKS)[:6], "spawn", "copy", "fork",
                                     "wait_child", "ready", *list(MARKS)[6:])}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build(source, proofs, out, detail=False):
    original = source / "knix.c"
    report = json.loads(proofs.read_bytes())
    marks = DETAIL if detail else MARKS
    if report.get("target") == "linux-arm64" and report.get("arch") == "arm64":
        package = dict(report, generated=report["controller_c"])
    else:
        package = report["packages"]["linux-x64"]
    if sha(original) != SOURCE or package["generated"] != SOURCE:
        raise ValueError("different generated controller")
    for name in ("knix", "knix-bootstrap"):
        if sha(source / name) != package["files"][name]:
            raise ValueError("different package file " + name)
    lines = original.read_text().splitlines(keepends=True)
    for i, (line, prefix) in enumerate(marks.values()):
        if not lines[line-1].lstrip().startswith(prefix):
            raise ValueError("unexpected C line " + str(line))
        lines[line-1] = f"    knix_times[{i}] = k_os_clock_ns();\n" + lines[line-1]
    lines[8563] += f"static volatile int64_t knix_times[{len(marks)}];\n"
    values = [f"(long long)knix_times[{i}]" for i in range(len(marks))]
    if detail:
        if "knix_linux_trace_next_g16(" not in lines[39014] or "event_g = t1266;" not in lines[39015]:
            raise ValueError("unexpected dispatch markers")
        lines[8563] += "static int64_t knix_events, knix_wait_ns;\n"
        lines[39014] = "        int64_t knix_tick = k_os_clock_ns();\n" + lines[39014]
        lines[39015] = "        knix_wait_ns += k_os_clock_ns() - knix_tick; ++knix_events;\n" + lines[39015]
        values.extend(["(long long)knix_events", "(long long)knix_wait_ns"])
    # Emit once on return, after every measured inner phase.
    fields = " ".join(['" %lld"'] * len(values))
    lines[18602] = lines[18602].replace("t219 = t237;", f"""
    fprintf(stderr, "knix-times"{fields} "\\n",
            {', '.join(values)});
    t219 = t237;""")
    out.mkdir(mode=0o700)
    generated = out / "timed.c"
    generated.write_text("".join(lines))
    abi = source / "knix-linux-abi.S"
    flags = ["cc", "-O2", "-fPIE", "-pie", "-pthread", "-DKNIX_LINUX_NATIVE_BUILD"]
    subprocess.run([*flags, generated, abi, "-lm", "-o", out / "knix"], check=True)
    shutil.copy2(source / "knix-bootstrap", out)
    record = dict(schema=1, binding=package["binding"], source=SOURCE, marks=list(marks),
                  abi=sha(abi), generated=sha(generated), binary=sha(out / "knix"),
                  bootstrap=sha(out / "knix-bootstrap"), flags=flags)
    (out / "build.json").write_text(json.dumps(record, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "proofs", "out"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--detail", action="store_true")
    build(**vars(parser.parse_args()))
