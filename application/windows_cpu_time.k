import application.thread_calls;
import domain.execution.cpu_time;
import domain.execution.page_arena;
import domain.execution.process_group;
import domain.execution.thread_group;
import platform.windows_api;
import shim.linux_cpu_time;
import shim.linux_x86_64.syscall;

namespace knix_windows_cpu;

struct Meter {
    last: knix_execution::CpuTime = knix_execution::CpuTime {},
    valid: bool = false,
}

fn sample(handle: u64) -> Meter {
    var created: u64 = 0;
    var exited: u64 = 0;
    var kernel: u64 = 0;
    var user: u64 = 0;
    let ok = knix_win::thread_times(handle, created, exited, kernel, user) != 0;
    // Windows reports the cumulative per-thread CPU counters in 100 ns units.
    return Meter { knix_execution::CpuTime { user * 100, kernel * 100 }, ok };
}

fn charge(meter: Meter&, native: u64, process: knix_execution::ProcessEntry&,
          thread: knix_execution::GuestThread&) -> bool {
    let next = sample(native);
    if meter.valid && next.valid {
        let elapsed = knix_execution::elapsed_cpu(meter.last, next.last);
        process.cpu = knix_execution::sum_cpu(process.cpu, elapsed);
        thread.cpu = knix_execution::sum_cpu(thread.cpu, elapsed);
    }
    meter = next;
    return next.valid;
}

fn write_rusage(memory: const knix_execution::GuestMemory&, address: u64, cpu: knix_execution::CpuTime) -> i64 {
    let record = knix_cpu_abi::rusage(cpu);
    let size = (record.len * 8) as u64;
    if !knix_threads::writable(memory, address, size) { return knix_abi::ERR_FAULT; }
    knix_win::copy_native_word_slice(address, record[..], size);
    return 0;
}

fn rusage(memory: const knix_execution::GuestMemory&, who: i32, address: u64,
          process: const knix_execution::ProcessEntry&, thread: const knix_execution::GuestThread&) -> i64 {
    if who == knix_cpu_abi::RUSAGE_SELF { return write_rusage(memory, address, process.cpu); }
    if who == knix_cpu_abi::RUSAGE_CHILDREN { return write_rusage(memory, address, process.waited_cpu); }
    if who == knix_cpu_abi::RUSAGE_THREAD { return write_rusage(memory, address, thread.cpu); }
    return knix_abi::ERR_INVAL;
}

fn times(memory: const knix_execution::GuestMemory&, address: u64, elapsed_ns: i64,
         process: const knix_execution::ProcessEntry&) -> i64 {
    if elapsed_ns < 0 { return knix_abi::ERR_IO; }
    if address != 0 {
        let record = knix_cpu_abi::times(process.cpu, process.waited_cpu);
        let size = (record.len * 8) as u64;
        if !knix_threads::writable(memory, address, size) { return knix_abi::ERR_FAULT; }
        knix_win::copy_native_word_slice(address, record[..], size);
    }
    return elapsed_ns / (knix_cpu_abi::NS_PER_TICK as i64);
}
