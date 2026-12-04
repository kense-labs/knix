import domain.execution.cpu_time;

namespace knix_cpu_abi;

let CLOCK_TICKS: u64 = 100;
let NS_PER_SECOND: u64 = 1_000_000_000;
let NS_PER_TICK: u64 = NS_PER_SECOND / CLOCK_TICKS;
let RUSAGE_SELF: i32 = 0;
let RUSAGE_CHILDREN: i32 = -1;
let RUSAGE_THREAD: i32 = 1;
let RUSAGE_WORDS: i64 = 18;

fn times(process: knix_execution::CpuTime, children: knix_execution::CpuTime) -> u64[4] {
    return [process.user_ns / NS_PER_TICK, process.system_ns / NS_PER_TICK,
            children.user_ns / NS_PER_TICK, children.system_ns / NS_PER_TICK];
}

fn rusage(cpu: knix_execution::CpuTime) -> u64[RUSAGE_WORDS] {
    var words: u64[RUSAGE_WORDS] = [0; RUSAGE_WORDS];
    words[0] = cpu.user_ns / NS_PER_SECOND;
    words[1] = cpu.user_ns % NS_PER_SECOND / 1000;
    words[2] = cpu.system_ns / NS_PER_SECOND;
    words[3] = cpu.system_ns % NS_PER_SECOND / 1000;
    return words;
}
