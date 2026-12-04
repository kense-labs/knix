import std;
import application.file_calls;
import application.windows_code;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.execution.thread_group;
import domain.resources.descriptor_table;
import domain.resources.pipes;
import platform.windows_api;
import shim.elf64;
import shim.linux_x86_64.syscall;
import shim.x86_64.code_map;

namespace knix_windows_pipes;

let WAIT: i64 = -4096;
let SIGPIPE: i32 = 13;
let MAX_IOV: i64 = 1024;
let IOV_SIZE: i64 = 16;
let MAX_RW_COUNT: u64 = 0x7ffff000;

struct WriteSpan {
    address: u64,
    size: u64,
}

struct PipeRequest {
    description: i64 = -1,
    operation: u64 = 0,
    address: u64 = 0,
    length: u64 = 0,
    completed: i64 = 0,
    vector_count: i64 = 0,
}

root struct PipeRequests {
    entries: PipeRequest[knix_execution::THREAD_LIMIT] = [PipeRequest {}; knix_execution::THREAD_LIMIT],
    vectors: WriteSpan[>..] = [],
    active: i64 = 0,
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

fn endpoint(table: const knix_resources::DescriptorTable&, operation: u64, fd: u64) -> i64 {
    if operation != knix_abi::SYS_READ && operation != knix_abi::SYS_WRITE && operation != knix_abi::SYS_WRITEV { return -1; }
    let index = knix_resources::slot(table, knix_resources::GuestFd { (fd & 0xffffffff) as i64 });
    if index < 0 { return -1; }
    let kind = if operation == knix_abi::SYS_READ { knix_resources::ResourceKind.PipeRead } else { knix_resources::ResourceKind.PipeWrite };
    return if table.descriptions[index].kind == kind { index } else { -1 };
}

fn load_vectors(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
                address: u64, count: u64, spans: WriteSpan[>..]&) -> i64 {
    if count > (MAX_IOV as u64) { return knix_abi::ERR_INVAL; }
    if count == 0 { return 0; }
    let bytes = (count as i64) * IOV_SIZE;
    if knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_READ) < (bytes as u64) {
        return knix_abi::ERR_FAULT;
    }
    var vectors: u8[>..] = [];
    vectors.resize(bytes, 0);
    knix_windows_code::read(code, address, vectors[..]);
    for i in count as i64 {
        let start = i * IOV_SIZE;
        let size = knix_elf::le64(vectors[..], start + 8);
        if size > 0x7fffffffffffffff { return knix_abi::ERR_INVAL; }
        spans.push(WriteSpan { knix_elf::le64(vectors[..], start), size });
    }
    return 0;
}

fn submit(requests: PipeRequests&, slot: i64, memory: const knix_execution::GuestMemory&,
          code: const knix_x64_code::CodeMap&, table: knix_resources::DescriptorTable&, pipes: knix_pipes::Pipes&,
          description: i64, operation: u64, address: u64, count: u64) -> i64, bool {
    var length = min(count, MAX_RW_COUNT);
    var vector_count: i64 = 0;
    if operation == knix_abi::SYS_WRITEV {
        var spans: WriteSpan[>..] = [];
        let status = load_vectors(memory, code, address, count, spans);
        if status < 0 { return status, false; }
        length = 0;
        for span in spans { length = min(MAX_RW_COUNT, length + min(span.size, MAX_RW_COUNT)); }
        if length == 0 { return 0, false; }
        vector_count = spans.len;
        let begin = slot * MAX_IOV;
        let end = begin + vector_count;
        if requests.vectors.len < end { requests.vectors.resize(end, WriteSpan { 0, 0 }); }
        for span, index in spans { requests.vectors[begin + index] = span; }
    }
    if length == 0 { return 0, false; }
    // A sleeping operation retains the open description even if its fd is closed and reused.
    knix_resources::retain_description(table, description);
    requests.entries[slot] = PipeRequest { description, operation, address, length, 0, vector_count };
    requests.active += 1;
    return resume(requests, slot, memory, code, table, pipes);
}

fn finish(requests: PipeRequests&, slot: i64, table: knix_resources::DescriptorTable&) {
    knix_resources::release_description(table, requests.entries[slot].description);
    requests.entries[slot] = PipeRequest {};
    requests.active -= 1;
}

fn ready(request: PipeRequest, table: const knix_resources::DescriptorTable&, pipes: const knix_pipes::Pipes&) -> bool {
    if request.description < 0 { return true; }
    let file = table.descriptions[request.description];
    if (file.status_flags & knix_io::O_NONBLOCK) != 0 { return true; }
    let size = knix_pipes::available(pipes, file.resource);
    if request.operation == knix_abi::SYS_READ {
        return size != 0 || !knix_pipes::has_end(table, file.resource, .PipeWrite);
    }
    let minimum = if request.length <= knix_pipes::ATOMIC_BYTES { request.length as i64 } else { 1 };
    return knix_pipes::CAPACITY - size >= minimum || !knix_pipes::has_end(table, file.resource, .PipeRead);
}

fn resume(requests: PipeRequests&, slot: i64, memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
          table: knix_resources::DescriptorTable&, pipes: knix_pipes::Pipes&) -> i64, bool {
    let request = requests.entries[slot];
    let file = table.descriptions[request.description];
    var result: i64 = 0;
    var broken = false;
    if request.operation == knix_abi::SYS_READ {
        result = read(memory, table, pipes, file, request.address, request.length);
    } else if !knix_pipes::has_end(table, file.resource, .PipeRead) {
        result = if request.completed == 0 { knix_abi::ERR_PIPE } else { request.completed };
        broken = true;
    } else if request.operation == knix_abi::SYS_WRITEV {
        let begin = slot * MAX_IOV;
        result = write(memory, code, pipes, file, requests.entries[slot], requests.vectors[begin..begin + request.vector_count]);
    } else {
        let spans: WriteSpan[1] = [WriteSpan { request.address, request.length }];
        result = write(memory, code, pipes, file, requests.entries[slot], spans[..]);
    }
    if result != WAIT { finish(requests, slot, table); }
    return result, broken;
}

fn read(memory: const knix_execution::GuestMemory&, table: const knix_resources::DescriptorTable&,
        pipes: knix_pipes::Pipes&, description: knix_resources::OpenFileDescription,
        address: u64, length: u64) -> i64 {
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

fn write(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&, pipes: knix_pipes::Pipes&,
         description: knix_resources::OpenFileDescription, request: PipeRequest&, spans: const WriteSpan[:]) -> i64 {
    let remaining = request.length - (request.completed as u64);
    let room = (knix_pipes::CAPACITY - knix_pipes::available(pipes, description.resource)) as u64;
    let atomic = request.length <= knix_pipes::ATOMIC_BYTES;
    let nonblock = (description.status_flags & knix_io::O_NONBLOCK) != 0;
    if room == 0 || (atomic && room < remaining) {
        if !nonblock { return WAIT; }
        return if request.completed == 0 { knix_abi::ERR_AGAIN } else { request.completed };
    }

    var bytes: u8[>..] = [];
    bytes.resize(min(room, remaining) as i64, 0);
    var used: i64 = 0;
    var skip = request.completed as u64;
    var fault = false;
    for span in spans {
        if used == bytes.len { break; }
        if skip >= span.size { skip -= span.size; continue; }
        let size = min(span.size - skip, (bytes.len - used) as u64);
        if span.address >= knix_execution::USER_END || skip >= knix_execution::USER_END - span.address { fault = true; break; }
        let source = span.address + skip;
        skip = 0;
        let readable = knix_execution::accessible(memory, knix_execution::GuestAddress { source }, knix_execution::CAN_READ);
        let count = min(size, readable) as i64;
        if count != 0 { knix_windows_code::read(code, source, bytes[used..used + count]); }
        used += count;
        if (count as u64) < size { fault = true; break; }
    }
    if fault && (atomic || request.completed + used == 0) { return knix_abi::ERR_FAULT; }
    if !knix_pipes::append(pipes, description.resource, bytes[..used]) { return knix_abi::ERR_IO; }
    request.completed += used;
    if !fault && !nonblock && (request.completed as u64) < request.length { return WAIT; }
    return request.completed;
}
