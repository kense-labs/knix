import domain.execution.address_space;
import domain.execution.page_arena;
import domain.execution.thread_group;
import shim.elf64;
import shim.linux_x86_64.syscall;

namespace knix_scheduling;

let OTHER: u64 = 0;
let ROUND_ROBIN: u64 = 2;
let MAX_PRIORITY: u32 = 99;

fn accepts(operation: u64) -> bool {
    return operation >= knix_abi::SYS_SCHED_SETPARAM && operation <= knix_abi::SYS_SCHED_GET_PRIORITY_MIN;
}

fn priority_range(operation: u64) -> bool {
    return operation == knix_abi::SYS_SCHED_GET_PRIORITY_MIN || operation == knix_abi::SYS_SCHED_GET_PRIORITY_MAX;
}

fn dispatch<Read, Write>(group: knix_execution::ThreadGroup&, slot: i64, memory: const knix_execution::GuestMemory&,
                         operation: u64, first: u64, second: u64, third: u64, privileged: bool,
                         read: Read, write: Write) -> i64 {
    if priority_range(operation) {
        let policy = first & 0xffffffff;
        if policy == OTHER { return 0; }
        if policy != ROUND_ROBIN { return knix_abi::ERR_INVAL; }
        return if operation == knix_abi::SYS_SCHED_GET_PRIORITY_MIN { 1 } else { MAX_PRIORITY as i64 };
    }
    if (first & 0x80000000) != 0 { return knix_abi::ERR_INVAL; }
    let change_policy = operation == knix_abi::SYS_SCHED_SETSCHEDULER;
    let argument = if change_policy { third } else { second };
    if argument == 0 && operation != knix_abi::SYS_SCHED_GETSCHEDULER { return knix_abi::ERR_INVAL; }
    if slot < 0 { return knix_abi::ERR_SRCH; }
    let thread: knix_execution::GuestThread& = group.entries[slot];
    let current = if thread.realtime_priority > 0 { ROUND_ROBIN } else { OTHER };
    if operation == knix_abi::SYS_SCHED_GETSCHEDULER { return current as i64; }
    let address = knix_execution::GuestAddress { argument };
    var data: u8[4] = [0; 4];
    if operation == knix_abi::SYS_SCHED_GETPARAM {
        if knix_execution::accessible(memory, address, knix_execution::CAN_WRITE) < 4 { return knix_abi::ERR_FAULT; }
        data[0] = thread.realtime_priority as u8;
        return if write(argument, data[..]) == 4 { 0 } else { knix_abi::ERR_FAULT };
    }
    let policy = if change_policy { second & 0xffffffff } else { current };
    if policy != OTHER && policy != ROUND_ROBIN { return knix_abi::ERR_INVAL; }
    if knix_execution::accessible(memory, address, knix_execution::CAN_READ) < 4 || read(argument, data[..]) != 4 {
        return knix_abi::ERR_FAULT;
    }
    let priority = knix_elf::le32(data[..], 0);
    if priority > MAX_PRIORITY || (policy == OTHER && priority != 0) || (policy == ROUND_ROBIN && priority == 0) {
        return knix_abi::ERR_INVAL;
    }
    if !privileged && priority > (thread.realtime_priority as u32) { return knix_abi::ERR_PERM; }
    thread.realtime_priority = priority as i32;
    return 0;
}
