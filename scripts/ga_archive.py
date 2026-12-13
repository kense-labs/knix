"""Recompute a saved O34 checkpoint offline without inferring current job health."""
import argparse
import gzip
from pathlib import Path

from ga_check import checkpoint_digests, encode, inspect_payload, require, sha, strict_json
from stability import LOGS, replay_logs, summarize
from stability_pair import bind, check_advance


def check_prior(prior, inventory, inputs, digests):
    require(type(prior.get("schema")) is int and prior["schema"] == 1
            and prior.get("status") == "OFFLINE_REPLAY" and prior.get("source_status") == "PREFIX_ONLY",
            "expected previous prefix replay")
    require(all(prior.get(k) == inventory[k] for k in ("target", "commit", "zip_sha256"))
            and prior.get("inputs") == inputs, "previous replay inputs changed")
    require(len(digests) >= 2 and prior.get("checkpoint_sha256") == digests,
            "checkpoint history differs from previous replay")


def prior_history(path, inventory, initial, history):
    prior = strict_json(path.read_bytes())
    require(isinstance(prior, dict), "invalid previous replay")
    digests = checkpoint_digests(initial, history)
    check_prior(prior, inventory, initial["standard"]["inputs"], digests)
    return digests


def replay(archive, inventory, inputs, initial, previous, prior=None):
    latest = strict_json((archive / "pair.json").read_bytes())
    history = [initial, *previous]
    digests = checkpoint_digests(initial, previous)
    if prior is not None:
        check_prior(prior, inventory, inputs, digests)
    for item in history:
        require(encode(item) == encode(bind(inventory, item["standard"], item["exclusive"], True)),
                "historical package mismatch")
    for before, after in zip(history, [*previous, latest]):
        check_advance(before, after)
    partial = latest["status"] == "PREFIX_ONLY"
    require(encode(latest) == encode(bind(inventory, latest["standard"], latest["exclusive"], partial)),
            "archive package mismatch")
    reports, rss = {}, {}
    for mode in ("standard", "exclusive"):
        files = strict_json(gzip.decompress((archive / (mode + ".json.gz")).read_bytes()))
        require(set(files) == {name + ".jsonl" for name in LOGS}, "unexpected archived log set")
        data, record = replay_logs(lambda name: files[name + ".jsonl"].encode(), inputs, False,
                                   history=[item[mode] for item in history])
        rss[mode] = {}
        actual = summarize(data, record, False, partial, mode == "exclusive", rss=rss[mode])
        require(encode(actual) == encode(latest[mode]), "archive summary mismatch " + mode)
        reports[mode] = {k: actual[k] for k in ("rounds", "cases", "resident_seconds", "cycles", "batches")}
        del files, data
    return dict(schema=1, status="OFFLINE_REPLAY", source_status=latest["status"],
                zip_sha256=inventory["zip_sha256"], commit=inventory["commit"], target=inventory["target"],
                inputs=inputs, checkpoint_sha256=[*digests, sha(encode(latest))],
                resident_rss=rss, modes=reports)


def verify(archive, package, fixtures, commit, initial, previous, development=False, prior_replay=None):
    first = strict_json(initial.read_bytes())
    target = first["target"]
    require(target in ("linux-x64", "linux-arm64"), "expected Linux package")
    bundle, = package.glob("*.zip")
    _, inventory = inspect_payload(bundle.read_bytes(), (package / "rebuild.json").read_bytes(),
                                   target, commit, development)
    require(encode(inventory) == (package / "dependencies.json").read_bytes(), "wrong inventory")
    inputs = {name: inventory["files"][name]["sha256"] for name in ("knix", "knix-bootstrap")}
    for name in ("concurrent.elf", "lifecycle.elf"):
        inputs[name] = sha((fixtures / name).read_bytes())
    prior = None
    if prior_replay is not None:
        prior = strict_json(prior_replay.read_bytes())
        require(isinstance(prior, dict), "invalid previous replay")
    return replay(archive, inventory, inputs, first, [strict_json(path.read_bytes()) for path in previous], prior)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    for name in ("package", "fixtures", "initial", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--previous", type=Path, action="append", default=[])
    parser.add_argument("--prior-replay", type=Path, help="require exactly one new checkpoint after this saved report")
    parser.add_argument("--commit", required=True)
    parser.add_argument("--development", action="store_true")
    args = vars(parser.parse_args())
    out = args.pop("out")
    result = verify(**args)
    with out.open("xb") as stream:
        stream.write(encode(result))
    print(result["status"], result["source_status"], result["zip_sha256"])
