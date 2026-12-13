"""Exact integer operations on validated positive measurements and SLOs."""


def rank_index(size, percentile):
    return (percentile * size + 99) // 100 - 1


def recovery_ms(elapsed_ns):
    return (elapsed_ns + 999999) // 1000000


def throughput_ok(jobs, wall_ns, min_jobs_sec):
    return jobs * 1000000000 >= min_jobs_sec * wall_ns
