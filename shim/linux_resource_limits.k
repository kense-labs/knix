import domain.execution.resource_limits;
import shim.elf64;
import shim.linux_stat;
import shim.linux_x86_64.syscall;

namespace knix_limit_abi;

let BYTES: i64 = 16;
let SIGXFSZ: u64 = 25;

fn resource(number: u64) -> knix_limits::Resource, bool {
    let id = number & 0xffffffff;
    if id == 0 { return .Cpu, true; }
    if id == 1 { return .FileSize, true; }
    if id == 2 { return .Data, true; }
    if id == 3 { return .Stack, true; }
    if id == 4 { return .Core, true; }
    if id == 6 { return .Processes, true; }
    if id == 7 { return .OpenFiles, true; }
    if id == 8 { return .MemoryLock, true; }
    if id == 9 { return .AddressSpace, true; }
    if id == 13 { return .Nice, true; }
    if id == 14 { return .RealtimePriority, true; }
    return .FileSize, false;
}

fn decode(data: const u8[:]) -> knix_limits::Limit {
    return knix_limits::Limit { knix_elf::le64(data, 0), knix_elf::le64(data, 8) };
}

fn encode(data: u8[:], limit: knix_limits::Limit) {
    knix_stat::put_field(data, 0, limit.soft, 8);
    knix_stat::put_field(data, 8, limit.hard, 8);
}

fn errno(error: knix_limits::LimitError) -> i64 {
    if error == .Invalid { return knix_abi::ERR_INVAL; }
    if error == .Permission { return knix_abi::ERR_PERM; }
    return 0;
}
