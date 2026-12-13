"""Replay a Linux x64 pilot before collecting the full review. Never grants GA."""
import argparse
from pathlib import Path

from ga_check import (TARGET, encode, inspect_payload, performance, pilot_metrics,
                      require, sha, strict_json)
from ga_pilot import timing_summary, validate_release


def replay(directory, inventory, expected, limits=None):
    def read(name):
        return strict_json((directory / name).read_bytes())

    require(encode(expected) == encode(read("expectations.json")), "different reference")
    report = read("pilot.json")
    measured = validate_release(report, inventory, expected["pilot_id"], expected)
    require(encode(measured) == encode(read("measurements.json")), "pilot summary mismatch")
    metrics = (pilot_metrics(measured, measured["native"]["jobs"]) if limits is None
               else performance(measured, limits))
    return dict(schema=1, status="MEASURED_ONLY" if limits is None else "LIMITS_MET",
                pilot_id=report["pilot_id"], pilot_sha256=sha(encode(report)),
                expectations_sha256=report["expectations_sha256"],
                slo_sha256=None if limits is None else sha(encode(limits)),
                sampling=timing_summary(report), metrics=metrics)


def review(directory, package, commit, reference, slo=None):
    archive, = package.glob("*.zip")
    binding, inventory = inspect_payload(archive.read_bytes(), (package / "rebuild.json").read_bytes(),
                                         TARGET, commit, False)
    require(encode(inventory) == (package / "dependencies.json").read_bytes(), "wrong inventory")
    limits = None
    if slo is not None:
        limits = strict_json(slo.read_bytes())
        require(isinstance(limits, dict), "invalid SLO")
    return dict(binding=binding, **replay(directory, inventory, strict_json(reference.read_bytes()), limits))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--package", required=True, type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--reference", required=True, type=Path, help="independent pre-run expectations")
    parser.add_argument("--slo", type=Path, help="optional latency, throughput, RSS and recovery limits")
    parser.add_argument("--out", required=True, type=Path)
    args = vars(parser.parse_args())
    out = args.pop("out")
    result = review(**args)
    with out.open("xb") as stream:
        stream.write(encode(result))
    print(result["status"], result["binding"]["zip_sha256"])
