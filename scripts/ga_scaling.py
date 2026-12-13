"""Recompute batch scaling from the two O34 fixture logs, independently of pilot timings."""
import argparse
import gzip
from pathlib import Path

from ga_check import encode, scaling, strict_json


def archived(directory, inventory):
    pair = strict_json((directory / "pair.json").read_bytes())

    def load(mode):
        logs = strict_json(gzip.decompress((directory / (mode + ".json.gz")).read_bytes()))
        return logs["concurrency.jsonl"].encode()

    return scaling(pair, inventory, load, partial=pair["status"] == "PREFIX_ONLY")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("inventory", type=Path)
    args = parser.parse_args()
    print(encode(archived(args.archive, strict_json(args.inventory.read_bytes()))).decode(), end="")
