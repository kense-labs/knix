"""Exercise long decimal arguments on the installed Linux and Windows controllers."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from package_smoke import stage

LIMITS = {"--rlimit-nice": (0, 40), "--rlimit-rtprio": (0, 99), "--mem-limit": (1, 2047),
          "--max-fds": (8, 256), "--max-procs": (1, 64), "--timeout": (100, 259290000),
          "--output-limit": (1, 64)}


def cases(limits=LIMITS):
    zeros = "0" * 4096
    for option, (low, high) in limits.items():
        for value in (low, high, high + 1):
            yield option, zeros + str(value), value <= high
        if low:
            yield option, zeros + str(low - 1), False
        for text in ("", zeros + "1x", zeros + "4294967296", "9" * 4096):
            yield option, text, False


def exercise(directory, work):
    binary, manifest = stage(directory, work)
    missing = work / "absent.elf"

    def call(args, image=missing):
        proc = subprocess.run([binary, "run", *args, "--", image], capture_output=True, timeout=30)
        return proc.returncode, proc.stdout, proc.stderr

    baseline = call([])
    if baseline[0] not in (125, 126) or baseline[1] or not baseline[2]:
        raise ValueError(("invalid missing image baseline", baseline))
    results = []
    for option, text, accepted in cases():
        result = call([option, text])
        if accepted:
            valid = result == baseline
        else:
            valid = result[0] == 2 and not result[1] and result[2].startswith(b"Usage: knix")
        if not valid:
            raise ValueError((option, len(text), text[-12:], accepted, result[0], result[2][:120]))
        results.append([option, len(text), hashlib.sha256(text.encode()).hexdigest(), accepted, result[0]])
    if call(["--timeout", "0"*4096 + "5000"], work / "example.elf") != (42, b"hello from knix\n", b""):
        raise ValueError("long timeout guest run failed")
    return dict(schema=1, target=manifest["target"], controller=manifest["files"][binary.name],
                sample=manifest["files"]["example.elf"], guest_exit=42, cases=results)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        report = exercise(Path(sys.argv[1]), Path(tmp))
    with Path(sys.argv[2]).open("x") as out:
        print(json.dumps(report, sort_keys=True, indent=2), file=out)
    print(len(report["cases"]), "argument checks and guest launch passed")
