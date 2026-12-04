import std;
import application.file_calls;
import application.windows_code;
import application.windows_io;
import application.windows_signals;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.execution.signal_mask;
import domain.execution.timers;
import domain.resources.descriptor_table;
import platform.windows_api;
import shim.elf64;
import shim.linux_x86_64.signal_fd;
import shim.linux_x86_64.syscall;
import shim.linux_x86_64.workspace;
import shim.x86_64.code_map;

namespace knix_windows_signal_fds;

fn configure(table: knix_resources::DescriptorTable&, memory: const knix_execution::GuestMemory&,
              code: const knix_x64_code::CodeMap&, fd: i32, address: u64, size: u64, flags: u64, arrivals: u64&) -> i64 {
    if size != 8 { return knix_abi::ERR_INVAL; }
    if knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_READ) < 8 {
        return knix_abi::ERR_FAULT;
    }
    if (flags & ~(knix_io::O_CLOEXEC | knix_io::O_NONBLOCK)) != 0 { return knix_abi::ERR_INVAL; }
    var bytes: u8[8] = [0; 8];
    knix_windows_code::read(code, address, bytes[..]);
    let mask = knix_execution::signal_mask_after(0, knix_elf::le64(bytes[..], 0), knix_execution::SET_MASK);
    if fd == -1 {
        let status = 2 | (flags & knix_io::O_NONBLOCK);
        let close = (flags & knix_io::O_CLOEXEC) != 0;
        let opened = knix_resources::open_resource(table, .SignalFd, 0, close, status);
        if opened < 0 { return knix_io::fd_result(opened); }
        table.descriptions[table.entries[opened]].signal_mask = mask;
        return opened;
    }
    let index = knix_resources::slot(table, knix_resources::GuestFd { fd });
    if index < 0 || (table.descriptions[index].status_flags & knix_workspace_abi::O_PATH) != 0 { return knix_abi::ERR_BADF; }
    if table.descriptions[index].kind != .SignalFd { return knix_abi::ERR_INVAL; }
    table.descriptions[index].signal_mask = mask;
    arrivals += 1;
    return fd;
}

fn description(table: const knix_resources::DescriptorTable&, operation: u64, fd: u64) -> i64 {
    if operation != knix_abi::SYS_READ && operation != knix_abi::SYS_READV { return -1; }
    let entry = knix_resources::slot(table, knix_resources::GuestFd { (fd & 0xffffffff) as i64 });
    return if entry >= 0 && table.descriptions[entry].kind == .SignalFd { entry } else { -1 };
}

fn start(requests: knix_windows_io::IoRequests&, slot: i64, table: knix_resources::DescriptorTable&,
         memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
         index: i64, operation: u64, address: u64, count: u64) -> i64 {
    var length = min(count, knix_windows_io::MAX_RW_COUNT);
    var vector_count: i64 = 0;
    if operation == knix_abi::SYS_READV {
        var spans: knix_windows_io::WriteSpan[>..] = [];
        let status = knix_windows_io::load_vectors(memory, code, address, count, spans);
        if status < 0 { return status; }
        length = knix_windows_io::save_vectors(requests, slot, spans[..]);
        if length == 0 { return 0; }
        vector_count = spans.len;
    } else if address >= knix_execution::USER_END || count > knix_execution::USER_END - address {
        return knix_abi::ERR_FAULT;
    }
    if length < (knix_x64_signal_fd::RECORD_SIZE as u64) { return knix_abi::ERR_INVAL; }
    knix_windows_io::hold(requests, slot, table, knix_windows_io::IoRequest { index, operation, address, length, 0, vector_count });
    return knix_windows_io::WAIT;
}

fn copy_record(memory: const knix_execution::GuestMemory&, spans: const knix_windows_io::WriteSpan[:],
               offset: u64, bytes: const u8[:]) -> bool {
    var remaining = offset;
    var copied: i64 = 0;
    for span in spans {
        if remaining >= span.size {
            remaining -= span.size;
            continue;
        }
        if span.address >= knix_execution::USER_END || remaining >= knix_execution::USER_END - span.address { return false; }
        let target = span.address + remaining;
        let length = min(span.size - remaining, (bytes.len - copied) as u64);
        let available = knix_execution::accessible(memory, knix_execution::GuestAddress { target }, knix_execution::CAN_WRITE);
        let amount = min(available, length);
        if amount != 0 { knix_win::copy_native_bytes(target, bytes[copied], amount); }
        if amount != length { return false; }
        copied += amount as i64;
        if copied == bytes.len { return true; }
        remaining = 0;
    }
    return false;
}

fn read(requests: const knix_windows_io::IoRequests&, slot: i64, memory: const knix_execution::GuestMemory&,
        file: knix_resources::OpenFileDescription, signals: knix_execution::SignalState&, shared: knix_execution::SignalState&,
        actions: const knix_execution::SignalActions&, timers: knix_timers::Timers&, initial: bool) -> i64 {
    let request = requests.entries[slot];
    let width = knix_x64_signal_fd::RECORD_SIZE;
    let single: knix_windows_io::WriteSpan[1] = [knix_windows_io::WriteSpan { request.address, request.length }];
    let begin = slot * knix_windows_io::MAX_IOV;
    let spans: const knix_windows_io::WriteSpan[:] = if request.operation == knix_abi::SYS_READV {
        requests.vectors[begin..begin + request.vector_count]
    } else { single[..] };
    let count = (request.length / (width as u64)) as i64;
    for index in count {
        let signal = knix_windows_signals::take_matching(signals, shared, actions, timers, file.signal_mask);
        if signal.number == 0 {
            if index > 0 { return index * width; }
            return if initial && (file.status_flags & knix_io::O_NONBLOCK) != 0 { knix_abi::ERR_AGAIN } else { knix_windows_io::WAIT };
        }
        var record: u8[knix_x64_signal_fd::RECORD_SIZE] = [0; knix_x64_signal_fd::RECORD_SIZE];
        knix_x64_signal_fd::write_record(record[..], signal);
        if !copy_record(memory, spans, (index * width) as u64, record[..]) {
            return if index == 0 { knix_abi::ERR_FAULT } else { index * width };
        }
    }
    return count * width;
}
