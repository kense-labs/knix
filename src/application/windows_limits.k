import application.windows_code;
import application.resource_limit_calls;
import domain.execution.address_space;
import domain.execution.process_group;
import domain.execution.resource_limits;
import domain.resources.descriptor_table;
import platform.windows_api;
import shim.x86_64.code_map;

namespace knix_windows_limits;

fn dispatch(processes: knix_execution::ProcessRegistry&, table: knix_resources::DescriptorTable&, active: i64, target: i64,
            memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
            operation: u64, a: u64, b: u64, c: u64, d: u64) -> i64 {
    let index = if target >= 0 { target } else { active };
    let limits: knix_limits::Limits& = processes.entries[index].limits;
    let original_open_files = limits.open_files.soft;
    let read = fn[code: const knix_x64_code::CodeMap&](address: u64, data: u8[:]) -> i64 {
        knix_windows_code::read(code, address, data);
        return data.len;
    };
    let write = fn(address: u64, data: const u8[:]) -> i64 {
        knix_win::copy_native_bytes(address, data[0], data.len as u64);
        return data.len;
    };
    let call = knix_limit_calls::request(operation, a, b, c, d);
    let result = knix_limit_calls::dispatch(memory, limits, target >= 0, call, false, read, write);
    if target == active && limits.open_files.soft != original_open_files { table.allocation_limit = limits.open_files.soft as i64; }
    return result;
}
