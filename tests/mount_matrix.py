"""One Linux workspace capacity for the exercise and the O36 receipt."""
from pathlib import Path
import re


def capacity():
    source = Path(__file__).resolve().parents[1] / "src/domain/resources/ro_mounts.k"
    value, = re.findall(r"^let MAX_RO_MOUNTS: i64 = ([1-9][0-9]*);$", source.read_text(), re.M)
    return int(value)


def expected_rows(limit):
    rows = [dict(read_only=n, no_workspace=42, deny_shared=126, deny_exclusive=126,
                 allow_shared=0, conflict=126, exclusive=0) for n in range(limit)]
    rows.append(dict(read_only=limit, no_workspace=42, full=126, full_shared=126))
    return rows


def marker(limit):
    return f"Linux workspace selection passed {6 * limit + 3} launches"
