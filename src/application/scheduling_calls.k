import application.cpu_placement;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.execution.scheduling;
import domain.execution.thread_group;
import shim.elf64;
import shim.linux_clock;
import shim.linux_scheduling;
import shim.linux_stat;
import shim.linux_x86_64.syscall;

namespace knix_scheduling;
namespace abi = knix_sched_abi;

let NORMAL_INTERVAL_NS: i64 = knix_execution::NORMAL_QUANTUM_MS * knix_linux_clock::NANOS_PER_MILLISECOND;

fn accepts(operation: u64) -> bool {
    return (operation >= knix_abi::SYS_SCHED_SETPARAM && operation <= knix_abi::SYS_SCHED_RR_GET_INTERVAL) ||
           operation == knix_abi::SYS_SCHED_GETATTR || operation == knix_abi::SYS_SCHED_SETATTR ||
           knix_cpu_placement::accepts(operation);
}

fn priority_range(operation: u64) -> bool {
    return operation == knix_abi::SYS_SCHED_GET_PRIORITY_MIN || operation == knix_abi::SYS_SCHED_GET_PRIORITY_MAX;
}

fn takes_tid(operation: u64) -> bool {
    return !priority_range(operation) && operation != knix_abi::SYS_GETCPU;
}

fn policy_number(policy: knix_execution::SchedulingPolicy) -> u64 {
    if policy == .Fifo { return abi::FIFO; }
    return if policy == .RoundRobin { abi::ROUND_ROBIN } else { abi::OTHER };
}

fn change_parameters(thread: knix_execution::GuestThread&, number: u64, priority: u32, reset: bool, privileged: bool,
                     update: knix_execution::UtilizationUpdate = knix_execution::UtilizationUpdate {}) -> i64 {
    if number > abi::ROUND_ROBIN || priority > knix_execution::SCHEDULING_MAX_PRIORITY ||
       (number == abi::OTHER) != (priority == 0) { return knix_abi::ERR_INVAL; }
    let policy: knix_execution::SchedulingPolicy =
        if number == abi::FIFO { .Fifo } else if number == abi::ROUND_ROBIN { .RoundRobin } else { .Other };
    let current = thread.scheduling;
    if !privileged && ((number != abi::OTHER && policy != current.policy) || priority > (current.priority as u32) ||
                       (current.reset_on_fork && !reset)) { return knix_abi::ERR_PERM; }
    let changed = policy != current.policy || (priority as i32) != current.priority;
    let utilization, valid = knix_execution::update_utilization(current.utilization, policy, changed, update);
    if !valid { return knix_abi::ERR_INVAL; }
    thread.scheduling = knix_execution::SchedulingParameters { policy, priority as i32, reset, utilization };
    if policy != current.policy { thread.run_position.remaining_ns = knix_execution::REALTIME_QUANTUM_NS; }
    return 0;
}

fn write_interval<Write>(memory: const knix_execution::GuestMemory&, address: knix_execution::GuestAddress,
                         policy: knix_execution::SchedulingPolicy, write: Write) -> i64 {
    let size = knix_linux_clock::TIME_BYTES;
    if knix_execution::accessible(memory, address, knix_execution::CAN_WRITE) < (size as u64) { return knix_abi::ERR_FAULT; }
    let interval = if policy == .Fifo { 0 }
                   else if policy == .RoundRobin { knix_execution::REALTIME_QUANTUM_NS }
                   else { NORMAL_INTERVAL_NS };
    var time: u8[knix_linux_clock::TIME_BYTES] = [0; knix_linux_clock::TIME_BYTES];
    knix_linux_clock::encode_time(time[..], interval);
    return if write(address.value, time[..]) == size { 0 } else { knix_abi::ERR_FAULT };
}

fn write_attributes<Write>(group: const knix_execution::ThreadGroup&, slot: i64, memory: const knix_execution::GuestMemory&,
                           pointer: u64, length: u64, flags: u64, write: Write) -> i64 {
    let size = (length & 0xffffffff) as i64;
    if pointer == 0 || (flags & 0xffffffff) != 0 || size < abi::ATTR_ORIGINAL_BYTES ||
       size > (knix_execution::PAGE_SIZE as i64) { return knix_abi::ERR_INVAL; }
    if slot < 0 { return knix_abi::ERR_SRCH; }
    let address = knix_execution::GuestAddress { pointer };
    if !knix_execution::within(address, size as u64, 0, knix_execution::USER_END) { return knix_abi::ERR_FAULT; }
    let common = if size < abi::ATTR_BYTES { size } else { abi::ATTR_BYTES };
    let current = group.entries[slot].scheduling;
    let reset = if current.reset_on_fork { abi::ATTR_RESET_ON_FORK } else { 0 };
    let runtime = if current.policy == .Other { NORMAL_INTERVAL_NS as u64 } else { 0 };
    let attr = abi::Attributes { policy_number(current.policy), reset, 0, current.priority as u32, runtime,
                                current.utilization.minimum, current.utilization.maximum };
    var bytes: u8[knix_execution::PAGE_SIZE] = [0; knix_execution::PAGE_SIZE];
    if size > abi::ATTR_BYTES {
        let tail = pointer + (abi::ATTR_BYTES as u64);
        let count = size - abi::ATTR_BYTES;
        if knix_execution::accessible(memory, knix_execution::GuestAddress { tail }, knix_execution::CAN_WRITE) < (count as u64) ||
           write(tail, bytes[abi::ATTR_BYTES..size]) != count { return knix_abi::ERR_FAULT; }
    }
    if knix_execution::accessible(memory, address, knix_execution::CAN_WRITE) < (common as u64) { return knix_abi::ERR_FAULT; }
    abi::encode_attributes(bytes[..abi::ATTR_BYTES], common, attr);
    return if write(pointer, bytes[..common]) == common { 0 } else { knix_abi::ERR_FAULT };
}

fn attribute_size_error<Write>(memory: const knix_execution::GuestMemory&, address: knix_execution::GuestAddress,
                                write: Write) -> i64 {
    if knix_execution::accessible(memory, address, knix_execution::CAN_WRITE) >= 4 {
        var size: u8[4] = [0; 4];
        knix_stat::put_field(size[..], 0, abi::ATTR_BYTES as u64, 4);
        write(address.value, size[..]);
    }
    return knix_abi::ERR_2BIG;
}

fn read_attributes<Read, Write>(memory: const knix_execution::GuestMemory&, pointer: u64, read: Read,
                                write: Write) -> abi::Attributes, i64 {
    let address = knix_execution::GuestAddress { pointer };
    var bytes: u8[knix_execution::PAGE_SIZE] = [0; knix_execution::PAGE_SIZE];
    let empty = abi::Attributes {};
    let readable = knix_execution::accessible(memory, address, knix_execution::CAN_READ);
    if readable < 4 || read(pointer, bytes[..4]) != 4 { return empty, knix_abi::ERR_FAULT; }
    let supplied: i64 = knix_elf::le32(bytes[..4], 0);
    let size = if supplied == 0 { abi::ATTR_ORIGINAL_BYTES } else { supplied };
    if size < abi::ATTR_ORIGINAL_BYTES || size > (knix_execution::PAGE_SIZE as i64) {
        return empty, attribute_size_error(memory, address, write);
    }
    if readable < (size as u64) || read(pointer, bytes[..size]) != size { return empty, knix_abi::ERR_FAULT; }
    if size > abi::ATTR_BYTES {
        for byte in bytes[abi::ATTR_BYTES..size] {
            if byte != 0 { return empty, attribute_size_error(memory, address, write); }
        }
    }
    let attr = abi::decode_attributes(bytes[..abi::ATTR_BYTES]);
    if size < abi::ATTR_BYTES && (attr.flags & abi::ATTR_UTIL_CLAMP) != 0 { return empty, knix_abi::ERR_INVAL; }
    return attr, 0;
}

fn set_attributes<Read, Write>(group: knix_execution::ThreadGroup&, slot: i64, memory: const knix_execution::GuestMemory&,
                                pointer: u64, flags: u64, privileged: bool, read: Read, write: Write) -> i64 {
    if pointer == 0 || (flags & 0xffffffff) != 0 { return knix_abi::ERR_INVAL; }
    let attr, status = read_attributes(memory, pointer, read, write);
    if status != 0 { return status; }
    if (attr.policy & 0x80000000) != 0 { return knix_abi::ERR_INVAL; }
    if slot < 0 { return knix_abi::ERR_SRCH; }
    if (attr.flags & ~abi::ATTR_KNOWN_FLAGS) != 0 { return knix_abi::ERR_INVAL; }
    if (attr.flags & ~abi::ATTR_IMPLEMENTED_FLAGS) != 0 { return knix_abi::ERR_OPNOTSUPP; }
    let thread: knix_execution::GuestThread& = group.entries[slot];
    let current = thread.scheduling;
    let keep_policy = (attr.flags & abi::ATTR_KEEP_POLICY) != 0;
    let keep_params = (attr.flags & abi::ATTR_KEEP_PARAMS) != 0;
    let number = if keep_policy { policy_number(current.policy) } else { attr.policy };
    let priority = if keep_params && current.policy != .Other { current.priority as u32 } else { attr.priority };
    let reset = if keep_policy { current.reset_on_fork } else { (attr.flags & abi::ATTR_RESET_ON_FORK) != 0 };
    if !keep_params && number == abi::OTHER &&
       (attr.nice != 0 || (attr.runtime != 0 && attr.runtime != (NORMAL_INTERVAL_NS as u64))) { return knix_abi::ERR_OPNOTSUPP; }
    let clamp = knix_execution::UtilizationUpdate { attr.utilization_minimum, attr.utilization_maximum,
        (attr.flags & abi::ATTR_UTIL_CLAMP_MIN) != 0, (attr.flags & abi::ATTR_UTIL_CLAMP_MAX) != 0 };
    return change_parameters(thread, number, priority, reset, privileged, clamp);
}

fn dispatch<Read, Write>(group: knix_execution::ThreadGroup&, slot: i64, memory: const knix_execution::GuestMemory&,
                         operation: u64, first: u64, second: u64, third: u64, fourth: u64, privileged: bool,
                         read: Read, write: Write) -> i64 {
    if knix_cpu_placement::accepts(operation) {
        return knix_cpu_placement::dispatch(memory, operation, slot, first, second, third, read, write);
    }
    if priority_range(operation) {
        let policy = first & 0xffffffff;
        if policy == abi::OTHER || policy == abi::BATCH || policy == abi::IDLE || policy == abi::DEADLINE { return 0; }
        if policy != abi::FIFO && policy != abi::ROUND_ROBIN { return knix_abi::ERR_INVAL; }
        return if operation == knix_abi::SYS_SCHED_GET_PRIORITY_MIN { 1 } else { knix_execution::SCHEDULING_MAX_PRIORITY as i64 };
    }
    if (first & 0x80000000) != 0 { return knix_abi::ERR_INVAL; }
    if operation == knix_abi::SYS_SCHED_GETATTR { return write_attributes(group, slot, memory, second, third, fourth, write); }
    if operation == knix_abi::SYS_SCHED_SETATTR { return set_attributes(group, slot, memory, second, third, privileged, read, write); }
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
        return (policy_number(current.policy) | (if current.reset_on_fork { abi::RESET_ON_FORK } else { 0 })) as i64;
    }
    if operation == knix_abi::SYS_SCHED_RR_GET_INTERVAL { return write_interval(memory, address, current.policy, write); }
    if operation == knix_abi::SYS_SCHED_GETPARAM {
        if knix_execution::accessible(memory, address, knix_execution::CAN_WRITE) < 4 { return knix_abi::ERR_FAULT; }
        data[0] = current.priority as u8;
        return if write(argument, data[..]) == 4 { 0 } else { knix_abi::ERR_FAULT };
    }

    let number = if change_policy { (second & 0xffffffff) & ~abi::RESET_ON_FORK } else { policy_number(current.policy) };
    let reset = if change_policy { (second & abi::RESET_ON_FORK) != 0 } else { current.reset_on_fork };
    return change_parameters(thread, number, knix_elf::le32(data[..], 0), reset, privileged);
}
