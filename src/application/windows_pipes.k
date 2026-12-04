import std;
import application.file_calls;
import application.windows_code;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.resources.descriptor_table;
import domain.resources.pipes;
import platform.windows_api;
import shim.elf64;
import shim.linux_x86_64.syscall;
import shim.x86_64.code_map;

namespace knix_windows_pipes;

let WAIT: i64 = -4096;
let SIGPIPE: u64 = 13;

struct WriteSpan {
    address: u64,
    size: u64,
}

fn signal_action(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
                 action: u64[4]&, requested: u64, previous: u64, mask_bytes: u64) -> i64 {
    if mask_bytes != 8 { return knix_abi::ERR_INVAL; }
    if (requested != 0 && knix_execution::accessible(memory, knix_execution::GuestAddress { requested }, knix_execution::CAN_READ) < 32) ||
       (previous != 0 && knix_execution::accessible(memory, knix_execution::GuestAddress { previous }, knix_execution::CAN_WRITE) < 32) {
        return knix_abi::ERR_FAULT;
    }
    var next: u64[4] = [0; 4];
    if requested != 0 {
        var bytes: u8[32] = [0; 32];
        knix_windows_code::read(code, requested, bytes[..]);
        for i in next.len { next[i] = knix_elf::le64(bytes[..], i * 8); }
        // This profile applies the default and ignored dispositions for SIGPIPE.
        if next[0] > 1 { return knix_abi::ERR_NOSYS; }
    }
    if previous != 0 { knix_win::copy_native_words(previous, action[0], 32); }
    if requested != 0 { action = next; }
    return 0;
}

fn create(memory: const knix_execution::GuestMemory&, table: knix_resources::DescriptorTable&,
          pipes: knix_pipes::Pipes&, address: u64, flags: u64) -> i64 {
    if (flags & ~(knix_io::O_CLOEXEC | knix_io::O_NONBLOCK)) != 0 { return knix_abi::ERR_INVAL; }
    if knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_WRITE) < 8 {
        return knix_abi::ERR_FAULT;
    }
    let pipe = knix_pipes::unused_slot(table);
    if pipe < 0 { return knix_abi::ERR_MFILE; }
    let close_on_exec = (flags & knix_io::O_CLOEXEC) != 0;
    let status = flags & knix_io::O_NONBLOCK;
    let reader = knix_resources::open_resource(table, .PipeRead, pipe, close_on_exec, status);
    if reader < 0 { return knix_abi::ERR_MFILE; }
    let writer = knix_resources::open_resource(table, .PipeWrite, pipe, close_on_exec, status | 1);
    if writer < 0 {
        knix_resources::close_descriptor(table, knix_resources::GuestFd { reader });
        return knix_abi::ERR_MFILE;
    }
    knix_pipes::reset(pipes, pipe);
    let descriptors = (reader as u64) | ((writer as u64) << 32);
    knix_win::copy_native_words(address, descriptors, 8);
    return 0;
}

fn read(memory: const knix_execution::GuestMemory&, table: const knix_resources::DescriptorTable&,
        pipes: knix_pipes::Pipes&, description: knix_resources::OpenFileDescription,
        address: u64, length: u64) -> i64 {
    if length == 0 { return 0; }
    let available = knix_pipes::available(pipes, description.resource);
    if available == 0 {
        if !knix_pipes::has_end(table, description.resource, .PipeWrite) { return 0; }
        return if (description.status_flags & knix_io::O_NONBLOCK) != 0 { knix_abi::ERR_AGAIN } else { WAIT };
    }
    let writable = knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_WRITE);
    let count = min(min(length, available as u64), writable) as i64;
    if count == 0 { return knix_abi::ERR_FAULT; }
    var bytes: u8[>..] = [];
    bytes.resize(count, 0);
    if !knix_pipes::take(pipes, description.resource, bytes[..]) { return knix_abi::ERR_IO; }
    knix_win::copy_native_bytes(address, bytes[0], count as u64);
    return count;
}

fn write(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
         table: const knix_resources::DescriptorTable&, pipes: knix_pipes::Pipes&,
         description: knix_resources::OpenFileDescription, spans: const WriteSpan[:]) -> i64 {
    let cap = knix_pipes::CAPACITY as u64;
    var requested: u64 = 0;
    for span in spans { requested = min(cap + 1, requested + min(span.size, cap + 1)); }
    if requested == 0 { return 0; }
    if !knix_pipes::has_end(table, description.resource, .PipeRead) { return knix_abi::ERR_PIPE; }
    let room = cap - (knix_pipes::available(pipes, description.resource) as u64);
    let atomic = requested <= knix_pipes::ATOMIC_BYTES;
    let nonblock = (description.status_flags & knix_io::O_NONBLOCK) != 0;
    if room == 0 || (atomic && room < requested) { return if nonblock { knix_abi::ERR_AGAIN } else { WAIT }; }

    var bytes: u8[>..] = [];
    bytes.resize(min(room, requested) as i64, 0);
    var used: i64 = 0;
    for span in spans {
        let size = min(span.size, (bytes.len - used) as u64);
        if size == 0 { continue; }
        let readable = knix_execution::accessible(memory, knix_execution::GuestAddress { span.address }, knix_execution::CAN_READ);
        let count = min(size, readable) as i64;
        if count != 0 { knix_windows_code::read(code, span.address, bytes[used..used + count]); }
        used += count;
        if (count as u64) < size {
            if atomic || used == 0 { return knix_abi::ERR_FAULT; }
            return if knix_pipes::append(pipes, description.resource, bytes[..used]) { used } else { knix_abi::ERR_IO };
        }
    }
    if !knix_pipes::append(pipes, description.resource, bytes[..used]) { return knix_abi::ERR_IO; }
    if !nonblock && (used as u64) < requested { return WAIT; }
    return used;
}
