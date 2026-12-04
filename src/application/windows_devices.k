import std;
import application.file_calls;
import application.random_calls;
import application.windows_io;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.resources.descriptor_table;
import domain.resources.device_nodes;
import platform.windows_api;
import shim.linux_x86_64.syscall;
import shim.linux_x86_64.workspace;
import shim.x86_64.code_map;

namespace knix_windows_devices;

fn open_node(table: knix_resources::DescriptorTable&, minor: i64, flags: u64) -> i64 {
    if (flags & knix_workspace_abi::O_DIRECTORY) != 0 { return knix_abi::ERR_NOTDIR; }
    if !knix_workspace_abi::permits_open(flags) { return knix_abi::ERR_INVAL; }
    if (flags & (knix_workspace_abi::O_CREAT | knix_workspace_abi::O_EXCL)) ==
       (knix_workspace_abi::O_CREAT | knix_workspace_abi::O_EXCL) { return knix_abi::ERR_EXIST; }
    let status = flags & ~(knix_io::O_CLOEXEC | knix_workspace_abi::O_CREAT | knix_workspace_abi::O_EXCL | knix_workspace_abi::O_TRUNC);
    return knix_io::fd_result(knix_resources::open_resource(table, .Character, minor, (flags & knix_io::O_CLOEXEC) != 0, status));
}

fn transfer_span(memory: const knix_execution::GuestMemory&, minor: i64, writing: bool, address: u64, length: u64) -> i64 {
    let start = knix_execution::GuestAddress { address };
    if !knix_execution::within(start, length, 0, knix_execution::USER_END) { return knix_abi::ERR_FAULT; }
    if writing {
        if minor == knix_devices::FULL { return knix_abi::ERR_NOSPC; }
        if length != 0 && (minor == knix_devices::RANDOM || minor == knix_devices::URANDOM) {
            let readable = knix_execution::accessible(memory, start, knix_execution::CAN_READ);
            if readable == 0 { return knix_abi::ERR_FAULT; }
            return min(readable, length) as i64;
        }
        return length as i64;
    }
    if minor == knix_devices::NULL || length == 0 { return 0; }
    if minor == knix_devices::RANDOM || minor == knix_devices::URANDOM {
        let write = fn(pointer: u64, bytes: const u8[:]) -> i64 {
            knix_win::copy_native_bytes(pointer, bytes[0], bytes.len as u64);
            return bytes.len;
        };
        return knix_random_calls::getrandom(memory, address, length, 0, write);
    }
    let count = min(length, knix_execution::accessible(memory, start, knix_execution::CAN_WRITE));
    if count == 0 { return knix_abi::ERR_FAULT; }
    let zeros: u8[4096] = [0; 4096];
    var copied: u64 = 0;
    while copied < count {
        let size = min(count - copied, zeros.len as u64);
        knix_win::copy_native_bytes(address + copied, zeros[0], size);
        copied += size;
    }
    return count as i64;
}

fn transfer(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
            node: knix_resources::OpenFileDescription, operation: u64, address: u64, count: u64, position: u64 = 0) -> i64 {
    let writing = operation == knix_abi::SYS_WRITE || operation == knix_abi::SYS_WRITEV || operation == knix_abi::SYS_PWRITE64;
    let access = node.status_flags & knix_workspace_abi::O_ACCMODE;
    if (writing && access == 0) || (!writing && access == 1) { return knix_abi::ERR_BADF; }
    if (operation == knix_abi::SYS_PREAD64 || operation == knix_abi::SYS_PWRITE64) && position > 0x7fffffffffffffff {
        return knix_abi::ERR_INVAL;
    }
    let limit = knix_windows_io::MAX_RW_COUNT;
    if operation != knix_abi::SYS_WRITEV && operation != knix_abi::SYS_READV {
        return transfer_span(memory, node.resource, writing, address, min(count, limit));
    }
    var spans: knix_windows_io::WriteSpan[>..] = [];
    let loaded = knix_windows_io::load_vectors(memory, code, address, count, spans);
    if loaded < 0 { return loaded; }
    var total: i64 = 0;
    for span in spans {
        let size = min(span.size, limit - (total as u64));
        if size == 0 { continue; }
        let transferred = transfer_span(memory, node.resource, writing, span.address, size);
        if transferred < 0 { return if total == 0 { transferred } else { total }; }
        total += transferred;
        if (transferred as u64) < size || (total as u64) == limit { break; }
    }
    return total;
}
