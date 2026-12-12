"""Compare two Linux build directories with a shared runner and workload."""
import argparse
import json
from pathlib import Path
from statistics import median
import subprocess
from tempfile import TemporaryDirectory


def compare(args):
    reports = {"baseline": [], "candidate": []}
    args.output.mkdir(parents=True, exist_ok=False)
    for group in range(3):
        for name in (list(reports) if group % 2 == 0 else reversed(reports)):
            controller = getattr(args, name) / "knix"
            with TemporaryDirectory() as work:
                result = subprocess.run([args.candidate / "knix-benchmark", controller,
                                         args.candidate / "benchmark-workload", work,
                                         args.environment, "31"], stdout=subprocess.PIPE,
                                        timeout=240, check=True)
            (args.output / f"{name}-{group}.json").write_bytes(result.stdout)
            data = json.loads(result.stdout)
            reports[name].append(data["workloads"])
    ratios = {}
    for test in reports["baseline"][0]:
        before, after = [median(row[test]["knix"]["median_ns"] for row in values)
                         for values in reports.values()]
        ratios[test] = after / before
        print(f"{test:22} {before / 1e6:8.3f} -> {after / 1e6:8.3f} ms ({ratios[test]-1:+.1%})")
    passed = ratios[args.target] <= .90 and max(ratios.values()) <= 1.05
    (args.output / "summary.json").write_text(json.dumps(dict(ratios=ratios, passed=passed,
                                                              target=args.target), indent=2))
    if not passed:
        raise SystemExit("Hold optimization for further measurement")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--environment", choices=["bare-metal", "virtual-machine"], required=True)
    parser.add_argument("--target", default="read-stream")
    compare(parser.parse_args())
