namespace knix_execution;

struct CpuTime {
    user_ns: u64 = 0,
    system_ns: u64 = 0,
}

fn sum_cpu(a: CpuTime, b: CpuTime) -> CpuTime {
    return CpuTime { a.user_ns + b.user_ns, a.system_ns + b.system_ns };
}

fn elapsed_cpu(before: CpuTime, after: CpuTime) -> CpuTime {
    return CpuTime {
        if after.user_ns >= before.user_ns { after.user_ns - before.user_ns } else { 0 },
        if after.system_ns >= before.system_ns { after.system_ns - before.system_ns } else { 0 },
    };
}
