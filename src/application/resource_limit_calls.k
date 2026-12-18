import domain.execution.address_space;
import domain.execution.page_arena;
import domain.execution.process_group;
import domain.execution.resource_limits;
import domain.execution.scheduling;
import domain.resources.descriptor_table;
import shim.linux_resource_limits;
import shim.linux_x86_64.syscall;

namespace knix_limit_calls;

let NICE_CEILING: u32 = 40;
let DEADLINE_GRANT: u64 = (1 as u64) << 63;
let MIN_MEM_MB: u32 = 1;
let MAX_MEM_MB: u32 = (knix_execution::MAX_ARENA_BYTES / (1024 * 1024)) as u32;
let MIN_FDS: u32 = 8;
let MAX_FDS: u32 = knix_resources::FD_LIMIT as u32;
let MIN_PROCS: u32 = 1;
let MAX_PROCS: u32 = knix_execution::PROCESS_LIMIT as u32;
let MIN_TIMEOUT_MS: u32 = 100;
let MAX_TIMEOUT_MS: u32 = 259_290_000;
let MIN_OUTPUT_MB: u32 = 1;
let MAX_OUTPUT_MB: u32 = 64;
let DEFAULT_OUTPUT_BYTES: u64 = 4 * 1024 * 1024;

struct SchedulingGrant {
    nice: u32 = 0,
    realtime: u32 = 0,
    deadline: bool = false,
    mem_limit_mb: u32 = 0,
    max_fds: u32 = 0,
    max_procs: u32 = 0,
    timeout_ms: u32 = 0,
    output_limit_mb: u32 = 0,
    unbounded_timeout: bool = false,
}

fn parse_bounded_u32(text: const u8[:], low: u32, high: u32) -> u32, bool {
    if text.len == 0 { return 0, false; }
    var value: u32 = 0;
    for byte in text {
        if byte < '0' || byte > '9' { return 0, false; }
        value = value * 10 + (byte - '0');
        if value > high { return 0, false; }
    }
    return value, value >= low;
}

fn grant_option(grant: SchedulingGrant&, option: const u8[:], text: const u8[:]) -> bool {
    if option == "--rlimit-nice" {
        let value, ok = parse_bounded_u32(text, 0, NICE_CEILING);
        if !ok { return false; }
        grant.nice = value;
        return true;
    }
    if option == "--rlimit-rtprio" {
        let value, ok = parse_bounded_u32(text, 0, knix_execution::SCHEDULING_MAX_PRIORITY);
        if !ok { return false; }
        grant.realtime = value;
        return true;
    }
    if option == "--mem-limit" {
        let value, ok = parse_bounded_u32(text, MIN_MEM_MB, MAX_MEM_MB);
        if !ok { return false; }
        grant.mem_limit_mb = value;
        return true;
    }
    if option == "--max-fds" {
        let value, ok = parse_bounded_u32(text, MIN_FDS, MAX_FDS);
        if !ok { return false; }
        grant.max_fds = value;
        return true;
    }
    if option == "--max-procs" {
        let value, ok = parse_bounded_u32(text, MIN_PROCS, MAX_PROCS);
        if !ok { return false; }
        grant.max_procs = value;
        return true;
    }
    if option == "--timeout" {
        let value, ok = parse_bounded_u32(text, MIN_TIMEOUT_MS, MAX_TIMEOUT_MS);
        if !ok { return false; }
        grant.timeout_ms = value;
        return true;
    }
    if option == "--output-limit" {
        let value, ok = parse_bounded_u32(text, MIN_OUTPUT_MB, MAX_OUTPUT_MB);
        if !ok { return false; }
        grant.output_limit_mb = value;
        return true;
    }
    return false;
}

fn valid_env_entry(text: const u8[:]) -> bool {
    if text.len < 2 { return false; }
    var eq: i64 = -1;
    for byte, idx in text {
        if byte == 0 { return false; }
        if byte == '=' && eq < 0 { eq = idx; }
    }
    return eq > 0;
}

fn has_env_key(entries: const u8[:][:], prefix: const u8[:]) -> bool {
    for item in entries {
        if item.len >= prefix.len && item[..prefix.len] == prefix { return true; }
    }
    return false;
}

fn timeout_ms(grant: SchedulingGrant, fallback_ms: i64) -> i64 {
    if grant.unbounded_timeout { return 0; }
    return if grant.timeout_ms == 0 { fallback_ms } else { grant.timeout_ms };
}

fn output_bytes(grant: SchedulingGrant) -> u64 {
    return if grant.output_limit_mb == 0 { DEFAULT_OUTPUT_BYTES }
           else { (grant.output_limit_mb as u64) * 1024 * 1024 };
}

fn arena_bytes(grant: SchedulingGrant) -> u64 {
    return if grant.mem_limit_mb == 0 { knix_execution::DEFAULT_ARENA_BYTES }
           else { (grant.mem_limit_mb as u64) * 1024 * 1024 };
}

fn fd_limit(grant: SchedulingGrant) -> i64 {
    return if grant.max_fds == 0 { knix_resources::DEFAULT_FD_LIMIT } else { grant.max_fds };
}

fn process_limit(grant: SchedulingGrant) -> i64 {
    return if grant.max_procs == 0 { knix_execution::DEFAULT_PROCESS_LIMIT } else { grant.max_procs };
}

fn pack_grant(grant: SchedulingGrant) -> u64 {
    let flags = if grant.deadline { DEADLINE_GRANT } else { 0 };
    return flags | ((grant.max_procs as u64) << 40) | ((grant.realtime as u64) << 32) |
           ((grant.max_fds as u64) << 17) | ((grant.mem_limit_mb as u64) << 8) | grant.nice;
}

fn unpack_grant(word: u64) -> SchedulingGrant, bool {
    let nice = (word & 0xff) as u32;
    let mem_limit_mb = ((word >> 8) & 0x1ff) as u32;
    let max_fds = ((word >> 17) & 0x1ff) as u32;
    let realtime = ((word >> 32) & 0xff) as u32;
    let max_procs = ((word >> 40) & 0xff) as u32;
    let unused = word & 0x7fff0000fc000000;
    let grant = SchedulingGrant { nice, realtime, (word & DEADLINE_GRANT) != 0, mem_limit_mb, max_fds, max_procs };
    let ok = unused == 0 && nice <= NICE_CEILING && realtime <= knix_execution::SCHEDULING_MAX_PRIORITY &&
             mem_limit_mb <= MAX_MEM_MB && (max_fds == 0 || (max_fds >= MIN_FDS && max_fds <= MAX_FDS)) &&
             max_procs <= MAX_PROCS;
    return grant, ok;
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
