import std;
import application.file_calls;
import application.windows_code;
import application.windows_terminals;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.execution.thread_group;
import domain.resources.descriptor_table;
import domain.resources.event_counters;
import domain.resources.pipes;
import domain.resources.terminals;
import platform.windows_api;
import shim.elf64;
import shim.linux_x86_64.syscall;
import shim.x86_64.code_map;

namespace knix_windows_io;

let WAIT: i64 = -4096;
let SIGPIPE: i32 = 13;
let MAX_IOV: i64 = 1024;
let IOV_SIZE: i64 = 16;
let MAX_RW_COUNT: u64 = 0x7ffff000;
let FIONBIO: u64 = 0x5421;
let FIOASYNC: u64 = 0x5452;
let FIONCLEX: u64 = 0x5450;
let FIOCLEX: u64 = 0x5451;

struct WriteSpan {
    address: u64,
    size: u64,
}

struct IoRequest {
    description: i64 = -1,
    operation: u64 = 0,
    address: u64 = 0,
    length: u64 = 0,
    completed: i64 = 0,
    vector_count: i64 = 0,
    writable_minimum: i64 = 1,
    expires: i64 = -1,
    observed: i64 = 0,
    event_value: u64 = knix_event_counters::INVALID_VALUE,
}

root struct IoRequests {
    entries: IoRequest[knix_execution::THREAD_LIMIT] = [IoRequest {}; knix_execution::THREAD_LIMIT],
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
    let actual = table.descriptions[index].kind;
    return if actual == kind || knix_resources::is_terminal(actual) { index } else { -1 };
}

fn user_range(address: u64, length: u64) -> bool {
    return address < knix_execution::USER_END && length <= knix_execution::USER_END - address;
}

fn load_vectors(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
                address: u64, count: u64, spans: WriteSpan[>..]&, validate_ranges: bool = false) -> i64 {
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
    if validate_ranges {
        for span in spans {
            if !user_range(span.address, span.size) { return knix_abi::ERR_FAULT; }
        }
    }
    return 0;
}

fn save_vectors(requests: IoRequests&, slot: i64, spans: const WriteSpan[:]) -> u64 {
    var length: u64 = 0;
    for span in spans { length = min(MAX_RW_COUNT, length + min(span.size, MAX_RW_COUNT)); }
    if length == 0 { return 0; }
    let begin = slot * MAX_IOV;
    let end = begin + spans.len;
    if requests.vectors.len < end { requests.vectors.resize(end, WriteSpan { 0, 0 }); }
    for span, index in spans { requests.vectors[begin + index] = span; }
    return length;
}

fn copy_to_guest(memory: const knix_execution::GuestMemory&, spans: const WriteSpan[:],
                 offset: u64, bytes: const u8[:]) -> i64 {
    var remaining = offset;
    var copied: i64 = 0;
    for span in spans {
        if remaining >= span.size {
            remaining -= span.size;
            continue;
        }
        if span.address >= knix_execution::USER_END || remaining >= knix_execution::USER_END - span.address { break; }
        let target = span.address + remaining;
        let length = min(span.size - remaining, (bytes.len - copied) as u64);
        let available = knix_execution::accessible(memory, knix_execution::GuestAddress { target }, knix_execution::CAN_WRITE);
        let amount = min(available, length);
        if amount != 0 { knix_win::copy_native_bytes(target, bytes[copied], amount); }
        copied += amount as i64;
        if amount != length || copied == bytes.len { break; }
        remaining = 0;
    }
    return copied;
}

fn flags_ioctl(table: knix_resources::DescriptorTable&, memory: const knix_execution::GuestMemory&,
               code: const knix_x64_code::CodeMap&, fd: knix_resources::GuestFd, request: u64, address: u64) -> i64 {
    if request == FIOCLEX || request == FIONCLEX {
        knix_resources::set_close_on_exec(table, fd, request == FIOCLEX);
        return 0;
    }
    let idx = knix_resources::slot(table, fd);
    if idx < 0 { return knix_abi::ERR_BADF; }
    if request != FIONBIO && !(request == FIOASYNC && table.descriptions[idx].kind == .UnixSocket) {
        return knix_abi::ERR_NOTTY;
    }
    if knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_READ) < 4 {
        return knix_abi::ERR_FAULT;
    }
    var bytes: u8[4] = [0; 4];
    knix_windows_code::read(code, address, bytes[..]);
    let file: knix_resources::OpenFileDescription& = table.descriptions[knix_resources::slot(table, fd)];
    let bit = if request == FIOASYNC { 0x2000 as u64 } else { knix_io::O_NONBLOCK };
    file.status_flags &= ~bit;
    if knix_elf::le32(bytes[..], 0) != 0 { file.status_flags |= bit; }
    return 0;
}

fn hold(requests: IoRequests&, slot: i64, table: knix_resources::DescriptorTable&, entry: IoRequest) {
    knix_resources::retain_description(table, entry.description);
    requests.entries[slot] = entry;
    requests.active += 1;
}

fn submit(requests: IoRequests&, slot: i64, memory: const knix_execution::GuestMemory&,
          code: const knix_x64_code::CodeMap&, table: knix_resources::DescriptorTable&, pipes: knix_pipes::Pipes&,
          terminals: knix_terminals::Terminals&, description: i64, operation: u64, address: u64, count: u64,
          now: i64) -> i64, bool, knix_windows_terminals::Event {
    let none = knix_windows_terminals::Event {};
    let file = table.descriptions[description];
    let access = file.status_flags & 3;
    if (operation == knix_abi::SYS_READ && access == 1) ||
       (operation != knix_abi::SYS_READ && access == 0) { return knix_abi::ERR_BADF, false, none; }
    var length = min(count, MAX_RW_COUNT);
    var vector_count: i64 = 0;
    if operation == knix_abi::SYS_WRITEV {
        var spans: WriteSpan[>..] = [];
        let status = load_vectors(memory, code, address, count, spans);
        if status < 0 { return status, false, none; }
        length = save_vectors(requests, slot, spans[..]);
        vector_count = spans.len;
    }
    if length == 0 { return 0, false, none; }
    // A sleeping operation retains the open description even if its fd is closed and reused.
    hold(requests, slot, table, IoRequest { description, operation, address, length, 0, vector_count });
    return resume(requests, slot, memory, code, table, pipes, terminals, now, false);
}

fn finish(requests: IoRequests&, slot: i64, table: knix_resources::DescriptorTable&) {
    knix_resources::release_description(table, requests.entries[slot].description);
    requests.entries[slot] = IoRequest {};
    requests.active -= 1;
}

fn ready(request: IoRequest, table: const knix_resources::DescriptorTable&, pipes: const knix_pipes::Pipes&,
         terminals: const knix_terminals::Terminals&, now: i64, wake: i64&) -> bool {
    if request.description < 0 { return true; }
    let file = table.descriptions[request.description];
    if (file.status_flags & knix_io::O_NONBLOCK) != 0 { return true; }
    if knix_resources::is_terminal(file.kind) { return terminal_ready(request, table, terminals, file, now, wake); }
    let size = knix_pipes::available(pipes, file.resource);
    if request.operation == knix_abi::SYS_READ {
        return size != 0 || !knix_pipes::has_end(table, file.resource, .PipeWrite);
    }
    let minimum = if request.length <= knix_pipes::ATOMIC_BYTES { request.length as i64 } else { 1 };
    return knix_pipes::CAPACITY - size >= minimum || !knix_pipes::has_end(table, file.resource, .PipeRead);
}

fn resume(requests: IoRequests&, slot: i64, memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
          table: knix_resources::DescriptorTable&, pipes: knix_pipes::Pipes&,
          terminals: knix_terminals::Terminals&, now: i64, interrupted: bool) -> i64, bool, knix_windows_terminals::Event {
    let request: IoRequest& = requests.entries[slot];
    let file = table.descriptions[request.description];
    let terminal = knix_resources::is_terminal(file.kind);
    var result: i64 = 0;
    var broken = false;
    var notice = knix_windows_terminals::Event {};
    if request.operation == knix_abi::SYS_READ {
        result = if terminal { read_terminal(memory, table, terminals, file, request, now, interrupted) }
                 else { read(memory, table, pipes, file, request.address, request.length) };
    } else if !terminal && !knix_pipes::has_end(table, file.resource, .PipeRead) {
        result = if request.completed == 0 { knix_abi::ERR_PIPE } else { request.completed };
        broken = true;
    } else {
        let single: WriteSpan[1] = [WriteSpan { request.address, request.length }];
        let begin = slot * MAX_IOV;
        let spans: const WriteSpan[:] = if request.operation == knix_abi::SYS_WRITEV {
            requests.vectors[begin..begin + request.vector_count]
        } else { single[..] };
        if terminal {
            let status, signal = write_terminal(memory, code, table, terminals, file, request, spans);
            result = status;
            notice = signal;
        } else { result = write(memory, code, pipes, file, request, spans); }
    }
    if result != WAIT { finish(requests, slot, table); }
    return result, broken, notice;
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
         description: knix_resources::OpenFileDescription, request: IoRequest&, spans: const WriteSpan[:]) -> i64 {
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
    let used, fault = copy_spans(memory, code, spans, request.completed as u64, bytes[..]);
    if fault && (atomic || request.completed + used == 0) { return knix_abi::ERR_FAULT; }
    if !knix_pipes::append(pipes, description.resource, bytes[..used]) { return knix_abi::ERR_IO; }
    request.completed += used;
    if !fault && !nonblock && (request.completed as u64) < request.length { return WAIT; }
    return request.completed;
}


fn copy_spans(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
              spans: const WriteSpan[:], offset: u64, bytes: u8[:]) -> i64, bool {
    var used: i64 = 0;
    var skip = offset;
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
    return used, fault;
}

fn terminal_ready(request: IoRequest, table: const knix_resources::DescriptorTable&,
                  terminals: const knix_terminals::Terminals&, file: knix_resources::OpenFileDescription,
                  now: i64, wake: i64&) -> bool {
    let tty: const knix_terminals::Terminal& = terminals.entries[file.resource];
    let master = file.kind == .TerminalMaster;
    if tty.hung_up { return true; }
    if master && tty.had_slave {
        let master_open, slave_open = knix_terminals::ends(table, file.resource);
        if !slave_open { return true; }
    }
    if request.operation != knix_abi::SYS_READ {
        return if master { tty.input.size < knix_terminals::CAPACITY }
               else { !tty.output_paused && tty.output.size <= knix_terminals::CAPACITY - request.writable_minimum };
    }
    if !master && tty.input_closed { return true; }
    let count = knix_terminals::next_read(tty, master);
    if master || knix_terminals::canonical(tty) { return count != 0; }
    let minimum = min(tty.attributes.characters[knix_terminals::VMIN] as u64, request.length) as i64;
    let timed = tty.attributes.characters[knix_terminals::VTIME] != 0;
    if minimum == 0 && (!timed || count != 0) { return true; }
    if minimum != 0 && count >= minimum { return true; }
    if timed && (minimum == 0 || count != 0) {
        if request.expires < 0 || count != request.observed || request.expires <= now { return true; }
        if request.expires < wake { wake = request.expires; }
    }
    return false;
}

fn read_terminal(memory: const knix_execution::GuestMemory&, table: const knix_resources::DescriptorTable&,
                 terminals: knix_terminals::Terminals&, file: knix_resources::OpenFileDescription,
                 request: IoRequest&, now: i64, interrupted: bool) -> i64 {
    let index = file.resource;
    let tty: knix_terminals::Terminal& = terminals.entries[index];
    let master = file.kind == .TerminalMaster;
    let nonblock = (file.status_flags & knix_io::O_NONBLOCK) != 0;
    let available = knix_terminals::next_read(tty, master);
    if tty.hung_up || (!master && tty.input_closed && available == 0) { return 0; }
    if master && available == 0 && tty.had_slave {
        let master_open, slave_open = knix_terminals::ends(table, index);
        if !slave_open { return knix_abi::ERR_IO; }
    }
    if master || knix_terminals::canonical(tty) {
        if available == 0 { return if nonblock { knix_abi::ERR_AGAIN } else { WAIT }; }
    } else if !tty.input_closed {
        let minimum = min(tty.attributes.characters[knix_terminals::VMIN] as u64, request.length) as i64;
        let time = tty.attributes.characters[knix_terminals::VTIME] as i64;
        if available == 0 && minimum == 0 && time == 0 { return 0; }
        if nonblock {
            if available == 0 { return knix_abi::ERR_AGAIN; }
        } else if available < max(1, minimum) && (!interrupted || available == 0) {
            if time == 0 || (minimum != 0 && available == 0) {
                request.expires = -1;
                request.observed = 0;
                return WAIT;
            }
            if request.expires < 0 || request.observed != available {
                request.expires = now + time * 100;
                request.observed = available;
            }
            if now < request.expires { return WAIT; }
            if available == 0 { return 0; }
        }
    }
    let base = index * knix_terminals::CAPACITY;
    let storage: const u16[:] = if master { terminals.output[base..base + knix_terminals::CAPACITY] }
                                else { terminals.input[base..base + knix_terminals::CAPACITY] };
    if !master && knix_terminals::eof_next(tty, storage) {
        let empty: u8[0] = [];
        return knix_terminals::take(tty, storage, false, empty[..]);
    }
    let writable = knix_execution::accessible(memory, knix_execution::GuestAddress { request.address }, knix_execution::CAN_WRITE);
    let count = min(min(request.length, available as u64), writable) as i64;
    if count == 0 { return knix_abi::ERR_FAULT; }
    var bytes: u8[>..] = [];
    bytes.resize(count, 0);
    let read = knix_terminals::take(tty, storage, master, bytes[..]);
    if read > 0 { knix_win::copy_native_bytes(request.address, bytes[0], read as u64); }
    return read;
}

fn terminal_write_result(request: const IoRequest&, flags: u64, error: i64) -> i64 {
    if error != 0 { return if request.completed != 0 { request.completed } else { error }; }
    if (request.completed as u64) == request.length { return request.completed; }
    if (flags & knix_io::O_NONBLOCK) == 0 { return WAIT; }
    return if request.completed != 0 { request.completed } else { knix_abi::ERR_AGAIN };
}

fn write_terminal(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
                  table: const knix_resources::DescriptorTable&, terminals: knix_terminals::Terminals&,
                  file: knix_resources::OpenFileDescription, request: IoRequest&, spans: const WriteSpan[:]) -> i64, knix_windows_terminals::Event {
    let index = file.resource;
    let tty: knix_terminals::Terminal& = terminals.entries[index];
    let master = file.kind == .TerminalMaster;
    let none = knix_windows_terminals::Event {};
    let master_open, slave_open = knix_terminals::ends(table, index);
    if tty.hung_up || (master && tty.had_slave && !slave_open) {
        return terminal_write_result(request, file.status_flags, knix_abi::ERR_IO), none;
    }
    let base = index * knix_terminals::CAPACITY;
    let output = terminals.output[base..base + knix_terminals::CAPACITY];
    let input = terminals.input[base..base + knix_terminals::CAPACITY];
    var signals: u64 = 0;
    var error: i64 = 0;
    var buffer: u8[4096] = [0; 4096];

    // Bound work per dispatch, even when canonical input discards an overlong line.
    let budget = min(request.length, (request.completed + knix_terminals::CAPACITY) as u64);
    while (request.completed as u64) < budget {
        if !master && tty.output_paused { break; }
        let length = min(buffer.len, budget - (request.completed as u64)) as i64;
        let copied, invalid = copy_spans(memory, code, spans, request.completed as u64, buffer[..length]);
        var written: i64 = 0;
        for byte in buffer[..copied] {
            if master {
                let accepted, event = knix_terminals::input_byte(tty, input, output, byte);
                if !accepted { break; }
                signals |= knix_windows_terminals::line_signal(event);
            } else if !knix_terminals::output_byte(tty, output, byte) {
                request.writable_minimum = if tty.output.size == knix_terminals::CAPACITY - 1 { 2 } else { 1 };
                break;
            }
            written += 1;
        }
        request.completed += written;
        if written != copied { break; }
        if invalid { error = knix_abi::ERR_FAULT; break; }
    }
    return terminal_write_result(request, file.status_flags, error), knix_windows_terminals::event(tty, signals);
}
