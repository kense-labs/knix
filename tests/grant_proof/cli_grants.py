"""Check exact option matching and observable repeated timeout updates on real guests."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from package_smoke import stage


def verify(package, root):
    binary, manifest = stage(package, root)
    source = root / "input"
    source.write_bytes(b"wait")
    cases = []

    def run(options, code):
        process = subprocess.run([binary, "run", *options, "--ro", "/input", source, "--", root / "example.elf"],
                                 timeout=45, capture_output=True)
        if process.returncode != code or source.read_bytes() != b"wait":
            raise ValueError((options, process.returncode, process.stdout[:120], process.stderr[:120]))
        if code == 2 and (process.stdout or not process.stderr.startswith(b"Usage: knix")):
            raise ValueError("unexpected invalid option result")
        if code == 14 and (process.stdout != b"hello from knix\n" or process.stderr):
            raise ValueError("wrong resumed guest output")
        cases.append(dict(options=options, exit=code))

    for option in ("--rlimit-nice", "--rlimit-rtprio", "--mem-limit", "--max-fds",
                   "--max-procs", "--timeout", "--output-limit"):
        for wrong in (option[:-1] + "x", option + "x", option[:-1]):
            run([wrong, "10" if option != "--timeout" else "1000"], 2)
    run(["--timeout", "1000", "--timeout", "99"], 2)
    run(["--timeout", "10000", "--timeout", "1000"], 124)
    run(["--timeout", "1000", "--timeout", "10000"], 14)
    return dict(schema=1, target=manifest["target"], controller=manifest["files"][binary.name],
                sample=manifest["files"]["example.elf"], cases=cases)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        record = verify(Path(sys.argv[1]), Path(tmp))
    with Path(sys.argv[2]).open("x") as out:
        print(json.dumps(record, indent=2, sort_keys=True), file=out)
    print(record["target"], len(record["cases"]), "grant CLI checks passed")
