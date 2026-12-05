import domain.execution.address_space;
import domain.execution.page_arena;
import domain.execution.scheduling;
import domain.execution.thread_group;
import shim.elf64;
import shim.linux_clock;
import shim.linux_x86_64.syscall;

namespace knix_scheduling;

let OTHER: u64 = 0;
let FIFO: u64 = 1;
let ROUND_ROBIN: u64 = 2;
let BATCH: u64 = 3;
let IDLE: u64 = 5;
let DEADLINE: u64 = 6;
let RESET_ON_FORK: u64 = 0x40000000;

fn accepts(operation: u64) -> bool {
    return operation >= knix_abi::SYS_SCHED_SETPARAM && operation <= knix_abi::SYS_SCHED_RR_GET_INTERVAL;
}

fn priority_range(operation: u64) -> bool {
    return operation == knix_abi::SYS_SCHED_GET_PRIORITY_MIN || operation == knix_abi::SYS_SCHED_GET_PRIORITY_MAX;
}

fn policy_number(policy: knix_execution::SchedulingPolicy) -> u64 {
    if policy == .Fifo { return FIFO; }
    return if policy == .RoundRobin { ROUND_ROBIN } else { OTHER };
}

fn write_interval<Write>(memory: const knix_execution::GuestMemory&, address: knix_execution::GuestAddress,
                         policy: knix_execution::SchedulingPolicy, write: Write) -> i64 {
    let size = knix_linux_clock::TIME_BYTES;
    if knix_execution::accessible(memory, address, knix_execution::CAN_WRITE) < (size as u64) { return knix_abi::ERR_FAULT; }
    let interval = if policy == .Fifo { 0 }
                   else if policy == .RoundRobin { knix_execution::REALTIME_QUANTUM_NS }
                   else { knix_execution::NORMAL_QUANTUM_MS * knix_linux_clock::NANOS_PER_MILLISECOND };
    var time: u8[knix_linux_clock::TIME_BYTES] = [0; knix_linux_clock::TIME_BYTES];
    knix_linux_clock::encode_time(time[..], interval);
    return if write(address.value, time[..]) == size { 0 } else { knix_abi::ERR_FAULT };
}

fn dispatch<Read, Write>(group: knix_execution::ThreadGroup&, slot: i64, memory: const knix_execution::GuestMemory&,
                         operation: u64, first: u64, second: u64, third: u64, privileged: bool,
                         read: Read, write: Write) -> i64 {
    if priority_range(operation) {
        let policy = first & 0xffffffff;
        if policy == OTHER || policy == BATCH || policy == IDLE || policy == DEADLINE { return 0; }
        if policy != FIFO && policy != ROUND_ROBIN { return knix_abi::ERR_INVAL; }
        return if operation == knix_abi::SYS_SCHED_GET_PRIORITY_MIN { 1 } else { knix_execution::SCHEDULING_MAX_PRIORITY as i64 };
    }
    if (first & 0x80000000) != 0 { return knix_abi::ERR_INVAL; }
    let change_policy = operation == knix_abi::SYS_SCHED_SETSCHEDULER;
    let setting = change_policy || operation == knix_abi::SYS_SCHED_SETPARAM;
    let argument = if change_policy { third } else { second };
    if change_policy && (second & 0x80000000) != 0 { return knix_abi::ERR_INVAL; }
    if argument == 0 && (setting || operation == knix_abi::SYS_SCHED_GETPARAM) { return knix_abi::ERR_INVAL; }
    let address = knix_execution::GuestAddress { argument };
    var data: u8[4] = [0; 4];
    if setting && (knix_execution::accessible(memory, address, knix_execution::CAN_READ) < 4 || read(argument, data[..]) != 4) {
        return knix_abi::ERR_FAULT;
    }
    if slot < 0 { return knix_abi::ERR_SRCH; }
    let thread: knix_execution::GuestThread& = group.entries[slot];
    let current = thread.scheduling;
    if operation == knix_abi::SYS_SCHED_GETSCHEDULER {
        return (policy_number(current.policy) | (if current.reset_on_fork { RESET_ON_FORK } else { 0 })) as i64;
    }
    if operation == knix_abi::SYS_SCHED_RR_GET_INTERVAL { return write_interval(memory, address, current.policy, write); }
    if operation == knix_abi::SYS_SCHED_GETPARAM {
        if knix_execution::accessible(memory, address, knix_execution::CAN_WRITE) < 4 { return knix_abi::ERR_FAULT; }
        data[0] = current.priority as u8;
        return if write(argument, data[..]) == 4 { 0 } else { knix_abi::ERR_FAULT };
    }

    let number = if change_policy { (second & 0xffffffff) & ~RESET_ON_FORK } else { policy_number(current.policy) };
    let priority = knix_elf::le32(data[..], 0);
    if number > ROUND_ROBIN || priority > knix_execution::SCHEDULING_MAX_PRIORITY || (number == OTHER) != (priority == 0) {
        return knix_abi::ERR_INVAL;
    }
    let policy: knix_execution::SchedulingPolicy =
        if number == FIFO { .Fifo } else if number == ROUND_ROBIN { .RoundRobin } else { .Other };
    let reset = if change_policy { (second & RESET_ON_FORK) != 0 } else { current.reset_on_fork };
    if !privileged && ((number != OTHER && policy != current.policy) || priority > (current.priority as u32) ||
                       (current.reset_on_fork && !reset)) { return knix_abi::ERR_PERM; }
    thread.scheduling = knix_execution::SchedulingParameters { policy, priority as i32, reset };
    if policy != current.policy { thread.run_position.remaining_ns = knix_execution::REALTIME_QUANTUM_NS; }
    return 0;
}
