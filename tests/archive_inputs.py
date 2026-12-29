"""Replay the checked-in GA evidence against the source bytes it records.

The evidence was imported with this commit. Its embedded build revisions
are not all ancestors of main. Only read data from the import, never execute
scripts from that revision or substitute it for a live candidate checkout.
"""
from contextlib import contextmanager
from functools import lru_cache
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
IMPORT = "d6ae87eadc84b67cfa1d8728080d97c3f311626a"


@lru_cache(maxsize=None)
def archived(path):
    try:
        return subprocess.check_output(["git", "--no-replace-objects", "show", f"{IMPORT}:{path}"],
                                       cwd=ROOT, stderr=subprocess.PIPE)
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(f"Archive replay needs {IMPORT}:{path}. Fetch the full Git history.") from exc


@contextmanager
def archive_proofs():
    """Scope the historical proof inputs to replay and synthetic tests."""
    import ga_check
    import ga_models

    with TemporaryDirectory() as tmp:
        tree = Path(tmp)
        # Keep the current validators, including the CLI used by the signed
        # fixture. Only the data files hashed by these validators are historical.
        for folder in ("scripts", "tests"):
            shutil.copytree(ROOT / folder, tree / folder, ignore=shutil.ignore_patterns("__pycache__", ".k-state"))
        for folder in ("docs", "src"):
            (tree / folder).symlink_to(ROOT / folder, target_is_directory=True)
        for name in ("contracts.k", "proof_bundle.py", "proof_release.py", "proof_arm64.py",
                     "decimal_proof/check.py", "decimal_proof/cli.py",
                     "grant_proof/check.py", "grant_proof/dispatch.c", "grant_proof/extract.py",
                     "output_proof/check.py", "output_proof/extract.py",
                     "output_proof/meter.c", "output_proof/vector.c", "output_proof/table.c"):
            (tree / "tests" / name).write_bytes(archived("tests/" + name))
        with patch.object(ga_check, "ROOT", tree), patch.object(ga_models, "ROOT", tree):
            yield
