"""Shared resident RSS rules. Keep twice the median to preserve half bytes."""


def window_seconds(seconds):
    return 600 if seconds >= 1800 else seconds / 4


def median_twice(values):
    data = sorted(values)
    n = len(data)
    if not n:
        raise ValueError("empty RSS window")
    return data[(n - 1) // 2] + data[n // 2]


def excessive(before, after):
    # Inputs are twice the median in bytes. Both limits are strict.
    return after - before > 16777216 and 10 * (after - before) > before
