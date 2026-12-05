import domain.execution.address_space;
import domain.execution.page_arena;
import domain.execution.resource_limits;
import domain.execution.scheduling;
import shim.linux_resource_limits;
import shim.linux_x86_64.syscall;

namespace knix_limit_calls;

let NICE_CEILING: u32 = 40;
let DEADLINE_GRANT: u64 = (1 as u64) << 63;

struct SchedulingGrant {
    nice: u32 = 0,
    realtime: u32 = 0,
    deadline: bool = false,
}

fn grant_option(grant: SchedulingGrant&, option: const u8[:], text: const u8[:]) -> bool {
    let nice = option == "--rlimit-nice";
    if (!nice && option != "--rlimit-rtprio") || text.len == 0 { return false; }
    let ceiling = if nice { NICE_CEILING } else { knix_execution::SCHEDULING_MAX_PRIORITY };
    var value: u32 = 0;
    for byte in text {
        if byte < '0' || byte > '9' { return false; }
        value = value * 10 + (byte - '0');
        if value > ceiling { return false; }
    }
    if nice { grant.nice = value; }
    else { grant.realtime = value; }
    return true;
}

fn pack_grant(grant: SchedulingGrant) -> u64 {
    let flags = if grant.deadline { DEADLINE_GRANT } else { 0 };
    return flags | ((grant.realtime as u64) << 32) | grant.nice;
}

fn unpack_grant(word: u64) -> SchedulingGrant, bool {
    let grant = SchedulingGrant { (word & 0xffffffff) as u32, ((word & ~DEADLINE_GRANT) >> 32) as u32,
                                  (word & DEADLINE_GRANT) != 0 };
    return grant, grant.nice <= NICE_CEILING && grant.realtime <= knix_execution::SCHEDULING_MAX_PRIORITY;
}

fn initialize_scheduling(limits: knix_limits::Limits&, grant: SchedulingGrant) {
    limits.nice = knix_limits::Limit { 0, grant.nice };
    limits.realtime = knix_limits::Limit { 0, grant.realtime };
}

fn accepts(operation: u64) -> bool {
    return operation == knix_abi::SYS_GETRLIMIT || operation == knix_abi::SYS_SETRLIMIT || operation == knix_abi::SYS_PRLIMIT64;
}

struct Request {
    id: u64,
    proposed: u64,
    previous: u64,
    writing: bool,
    reading: bool,
}

fn request(operation: u64, first: u64, second: u64, third: u64, fourth: u64) -> Request {
    if operation == knix_abi::SYS_PRLIMIT64 { return Request { second, third, fourth, third != 0, fourth != 0 }; }
    if operation == knix_abi::SYS_SETRLIMIT { return Request { first, second, 0, true, false }; }
    return Request { first, 0, second, false, true };
}

fn dispatch<Read, Write>(memory: const knix_execution::GuestMemory&, limits: knix_limits::Limits&, target_exists: bool,
                         call: Request, scheduling_only: bool, read: Read, write: Write) -> i64 {
    var data: u8[knix_limit_abi::BYTES] = [0; knix_limit_abi::BYTES];
    if call.writing {
        let address = knix_execution::GuestAddress { call.proposed };
        if knix_execution::accessible(memory, address, knix_execution::CAN_READ) < (data.len as u64) ||
           read(call.proposed, data[..]) != data.len { return knix_abi::ERR_FAULT; }
    }
    let resource, valid = knix_limit_abi::resource(call.id);
    if !valid || (scheduling_only && !knix_limits::scheduling_resource(resource)) { return knix_abi::ERR_INVAL; }
    if !target_exists { return knix_abi::ERR_SRCH; }
    let original = knix_limits::current(limits, resource);
    if call.writing {
        let changed = knix_limits::change(limits, resource, knix_limit_abi::decode(data[..]));
        if changed != .None { return knix_limit_abi::errno(changed); }
    }
    if call.reading {
        let address = knix_execution::GuestAddress { call.previous };
        if knix_execution::accessible(memory, address, knix_execution::CAN_WRITE) < (data.len as u64) { return knix_abi::ERR_FAULT; }
        knix_limit_abi::encode(data[..], original);
        if write(call.previous, data[..]) != data.len { return knix_abi::ERR_FAULT; }
    }
    return 0;
}
