import application.windows_code;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.execution.process_group;
import domain.execution.resource_limits;
import domain.resources.descriptor_table;
import platform.windows_api;
import shim.linux_resource_limits;
import shim.linux_x86_64.syscall;
import shim.x86_64.code_map;

namespace knix_windows_limits;

fn accepts(operation: u64) -> bool {
    return operation == knix_abi::SYS_GETRLIMIT || operation == knix_abi::SYS_SETRLIMIT || operation == knix_abi::SYS_PRLIMIT64;
}

fn dispatch(processes: knix_execution::ProcessRegistry&, table: knix_resources::DescriptorTable&, active: i64, target: i64,
            memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
            operation: u64, a: u64, b: u64, c: u64, d: u64) -> i64 {
    let prlimit = operation == knix_abi::SYS_PRLIMIT64;
    let proposed = if prlimit { c } else if operation == knix_abi::SYS_SETRLIMIT { b } else { 0 };
    let previous = if prlimit { d } else if operation == knix_abi::SYS_GETRLIMIT { b } else { 0 };
    let writing = proposed != 0 || operation == knix_abi::SYS_SETRLIMIT;
    var data: u8[knix_limit_abi::BYTES] = [0; knix_limit_abi::BYTES];
    if writing {
        if knix_execution::accessible(memory, knix_execution::GuestAddress { proposed }, knix_execution::CAN_READ) < (data.len as u64) {
            return knix_abi::ERR_FAULT;
        }
        knix_windows_code::read(code, proposed, data[..]);
    }
    let resource, valid = knix_limit_abi::resource(if prlimit { b } else { a });
    if !valid { return knix_abi::ERR_INVAL; }
    if target < 0 { return knix_abi::ERR_SRCH; }
    let limits: knix_limits::Limits& = processes.entries[target].limits;
    let original = knix_limits::current(limits, resource);
    if writing {
        let result = knix_limit_abi::errno(knix_limits::change(limits, resource, knix_limit_abi::decode(data[..])));
        if result < 0 { return result; }
        if target == active && resource == .OpenFiles { table.allocation_limit = limits.open_files.soft as i64; }
    }
    if previous != 0 || operation == knix_abi::SYS_GETRLIMIT {
        if knix_execution::accessible(memory, knix_execution::GuestAddress { previous }, knix_execution::CAN_WRITE) < (data.len as u64) {
            return knix_abi::ERR_FAULT;
        }
        knix_limit_abi::encode(data[..], original);
        knix_win::copy_native_bytes(previous, data[0], data.len as u64);
    }
    return 0;
}
