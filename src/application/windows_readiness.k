import std;
import application.windows_code;
import application.windows_event_polls;
import application.windows_ready_sources;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.execution.signal_mask;
import domain.resources.descriptor_table;
import domain.resources.event_polls;
import domain.resources.pipes;
import domain.resources.terminals;
import domain.resources.unix_sockets;
import platform.windows_api;
import shim.elf64;
import shim.linux_clock;
import shim.linux_x86_64.readiness;
import shim.linux_x86_64.syscall;
import shim.x86_64.code_map;

namespace knix_windows_readiness;

let WAIT: i64 = -4098;
let NS_PER_MS: u64 = knix_linux_clock::NANOS_PER_MILLISECOND as u64;
let MAX_TIME: i64 = knix_linux_clock::MAX_TIME;

enum WaitKind { None, Poll, Select, EventPoll }

struct Watch {
    descriptor: i32 = -1,
    events: u32 = 0,
}

struct Request {
    kind: WaitKind = WaitKind.None,
    watchers: Watch[knix_resources::FD_LIMIT] = [Watch {}; knix_resources::FD_LIMIT],
    count: i64 = 0,
    poll_address: u64 = 0,
    event_poll: i64 = -1,
    set_addresses: u64[3] = [0; 3],
    sets: u64[3 * knix_resources::FD_WORDS] = [0; 3 * knix_resources::FD_WORDS],
    set_bytes: i64 = 0,
    deadline: i64 = -1,
    timeout: u64 = 0,
    timeout_ns: u64 = 0,
    microseconds: bool = false,
    mask: u64 = 0,
    previous_mask: u64 = 0,
    use_mask: bool = false,
}

struct Report {
    count: i64 = 0,
    events: u16[knix_resources::FD_LIMIT] = [0; knix_resources::FD_LIMIT],
    sets: u64[3 * knix_resources::FD_WORDS] = [0; 3 * knix_resources::FD_WORDS],
    unready_polls: knix_resources::DescriptorBits = knix_resources::DescriptorBits {},
}

fn accepts(operation: u64) -> bool {
    return operation == knix_abi::SYS_POLL || operation == knix_abi::SYS_PPOLL ||
           operation == knix_abi::SYS_SELECT || operation == knix_abi::SYS_PSELECT6 ||
           operation == knix_abi::SYS_EPOLL_WAIT || operation == knix_abi::SYS_EPOLL_PWAIT ||
           operation == knix_abi::SYS_EPOLL_PWAIT2;
}

fn sample(request: const Request&, entries: const i64[:], table: const knix_resources::DescriptorTable&,
          pipes: const knix_pipes::Pipes&, terminals: const knix_terminals::Terminals&,
          sockets: const knix_unix_sockets::UnixSockets&,
          polls: const knix_event_polls::EventPolls&, pending_signals: u64, report: Report&,
          net_events: const u32[:] = []) {
    let select = request.kind == .Select;
    let words = knix_resources::FD_WORDS;
    for index in request.count {
        var fd = index;
        var requested: u32 = 0;
        let w = index >> 6;
        let bit = (1 as u64) << (index & 63);
        if select {
            let desired = request.sets[w] | request.sets[words + w] | request.sets[2 * words + w];
            if (desired & bit) == 0 { continue; }
        } else {
            fd = request.watchers[index].descriptor;
            requested = request.watchers[index].events;
            if fd < 0 { continue; }
        }
        let description = if fd < entries.len { entries[fd] } else { -1 };
        let events = if description < 0 { knix_ready_abi::POLLNVAL }
                     else { knix_windows_ready_sources::events(table, pipes, terminals, sockets, polls, description, select, pending_signals, net_events) };
        if events == 0 && description >= 0 && table.descriptions[description].kind == .EventPoll {
            knix_resources::bits_set(report.unready_polls, description);
        }
        if !select {
            let matching = events & (requested | knix_ready_abi::REPORT_ALWAYS);
            report.events[index] = matching as u16;
            if matching != 0 { report.count += 1; }
        } else {
            if description < 0 { report.count = knix_abi::ERR_BADF; return; }
            let select_events: u32[3] = [knix_ready_abi::SELECT_READ, knix_ready_abi::SELECT_WRITE, knix_ready_abi::SELECT_EXCEPT];
            for direction in 3 {
                let slot = direction * words + w;
                if (request.sets[slot] & bit) != 0 && (events & select_events[direction]) != 0 {
                    report.sets[slot] |= bit;
                    report.count += 1;
                }
            }
        }
    }
}

fn ready(request: const Request&, entries: const i64[:], table: const knix_resources::DescriptorTable&,
         pipes: const knix_pipes::Pipes&, terminals: const knix_terminals::Terminals&,
         sockets: const knix_unix_sockets::UnixSockets&,
         polls: const knix_event_polls::EventPolls&, pending_signals: u64, now: i64, wake: i64&,
         net_events: const u32[:] = []) -> bool {
    if request.deadline >= 0 {
        if now >= request.deadline { return true; }
        if request.deadline < wake { wake = request.deadline; }
    }
    if request.kind == .EventPoll { return knix_windows_ready_sources::pending_event_poll(table, polls, request.event_poll, pending_signals); }
    var report = Report {};
    sample(request, entries, table, pipes, terminals, sockets, polls, pending_signals, report, net_events);
    return report.count != 0;
}

fn prepare_timeout(request: Request&, memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
                   pointer: u64, microseconds: bool, now: i64) -> i64 {
    if pointer == 0 { return 0; }
    if knix_execution::accessible(memory, knix_execution::GuestAddress { pointer }, knix_execution::CAN_READ) < knix_ready_abi::TIME_BYTES {
        return knix_abi::ERR_FAULT;
    }
    var bytes: u8[knix_ready_abi::TIME_BYTES] = [0; knix_ready_abi::TIME_BYTES];
    knix_windows_code::read(code, pointer, bytes[..]);
    let ns = knix_linux_clock::decode_duration(bytes[..], microseconds);
    if ns < 0 { return knix_abi::ERR_INVAL; }
    let milliseconds = knix_linux_clock::ceil_milliseconds(ns);
    request.deadline = now + min(milliseconds, MAX_TIME - now);
    request.timeout = pointer;
    request.timeout_ns = ns as u64;
    request.microseconds = microseconds;
    return 0;
}

fn prepare_mask(request: Request&, memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
                pointer: u64, size: u64) -> i64 {
    if pointer == 0 { return 0; }
    if size != 8 { return knix_abi::ERR_INVAL; }
    if knix_execution::accessible(memory, knix_execution::GuestAddress { pointer }, knix_execution::CAN_READ) < 8 {
        return knix_abi::ERR_FAULT;
    }
    var bytes: u8[8] = [0; 8];
    knix_windows_code::read(code, pointer, bytes[..]);
    request.mask = knix_execution::signal_mask_after(0, knix_elf::le64(bytes[..], 0), knix_execution::SET_MASK);
    request.use_mask = true;
    return 0;
}

fn prepare_poll(request: Request&, memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
                limit: i64, operation: u64, args: const u64[:], now: i64) -> i64 {
    let count = args[1] & 0xffffffff;
    if count > (limit as u64) { return knix_abi::ERR_INVAL; }
    request.kind = .Poll;
    request.count = count as i64;
    request.poll_address = args[0];
    if request.count != 0 {
        let length = request.count * knix_ready_abi::POLLFD_BYTES;
        if knix_execution::accessible(memory, knix_execution::GuestAddress { request.poll_address }, knix_execution::CAN_READ) < (length as u64) {
            return knix_abi::ERR_FAULT;
        }
        var bytes: u8[knix_resources::FD_LIMIT * knix_ready_abi::POLLFD_BYTES] = [0; knix_resources::FD_LIMIT * knix_ready_abi::POLLFD_BYTES];
        knix_windows_code::read(code, request.poll_address, bytes[..length]);
        for index in request.count {
            let at = index * knix_ready_abi::POLLFD_BYTES;
            request.watchers[index] = Watch { knix_elf::le32(bytes[..length], at) as! i32, knix_elf::le16(bytes[..length], at + 4) };
        }
    }
    if operation == knix_abi::SYS_POLL {
        let timeout = (args[2] & 0xffffffff) as! i32;
        if timeout >= 0 { request.deadline = now + min(timeout as i64, MAX_TIME - now); }
        return 0;
    }
    let status = prepare_timeout(request, memory, code, args[2], false, now);
    if status != 0 { return status; }
    return prepare_mask(request, memory, code, args[3], args[4]);
}

fn prepare_select(request: Request&, memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
                  limit: i64, operation: u64, args: const u64[:], now: i64) -> i64 {
    let count = (args[0] & 0xffffffff) as! i32;
    if count < 0 { return knix_abi::ERR_INVAL; }
    request.kind = .Select;
    // The Linux kernel bounds nfds by the size of the process's fd table.
    request.count = min(count as i64, limit);
    let words = (request.count + 63) / 64;
    request.set_bytes = words * knix_ready_abi::FDSET_WORD_BYTES;
    if request.set_bytes != 0 {
        for direction in 3 {
            let pointer = args[direction + 1];
            request.set_addresses[direction] = pointer;
            if pointer == 0 { continue; }
            if knix_execution::accessible(memory, knix_execution::GuestAddress { pointer }, knix_execution::CAN_READ) < (request.set_bytes as u64) {
                return knix_abi::ERR_FAULT;
            }
            var bytes: u8[knix_resources::FD_WORDS * knix_ready_abi::FDSET_WORD_BYTES] =
                [0; knix_resources::FD_WORDS * knix_ready_abi::FDSET_WORD_BYTES];
            knix_windows_code::read(code, pointer, bytes[..request.set_bytes]);
            for w in words {
                request.sets[direction * knix_resources::FD_WORDS + w] = knix_elf::le64(bytes[..], w * 8);
            }
        }
    }
    let status = prepare_timeout(request, memory, code, args[4], operation == knix_abi::SYS_SELECT, now);
    if status != 0 || operation == knix_abi::SYS_SELECT || args[5] == 0 { return status; }
    let pair = args[5];
    if knix_execution::accessible(memory, knix_execution::GuestAddress { pair }, knix_execution::CAN_READ) < 16 {
        return knix_abi::ERR_FAULT;
    }
    var bytes: u8[16] = [0; 16];
    knix_windows_code::read(code, pair, bytes[..]);
    return prepare_mask(request, memory, code, knix_elf::le64(bytes[..], 0), knix_elf::le64(bytes[..], 8));
}

fn prepare_event_poll(request: Request&, memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
                      table: const knix_resources::DescriptorTable&, operation: u64, args: const u64[:], now: i64) -> i64 {
    let limit = (args[2] & 0xffffffff) as! i32;
    let width = knix_ready_abi::EPOLL_EVENT_BYTES as u64;
    if limit <= 0 || (limit as u64) > 0x7fffffff / width { return knix_abi::ERR_INVAL; }
    if args[1] >= knix_execution::USER_END || (limit as u64) * width > knix_execution::USER_END - args[1] {
        return knix_abi::ERR_FAULT;
    }
    let slot = knix_resources::slot(table, knix_resources::GuestFd { (args[0] & 0xffffffff) as i64 });
    if slot < 0 { return knix_abi::ERR_BADF; }
    if table.descriptions[slot].kind != .EventPoll { return knix_abi::ERR_INVAL; }
    request.kind = .EventPoll;
    request.event_poll = slot;
    request.poll_address = args[1];
    request.count = limit;
    if operation == knix_abi::SYS_EPOLL_PWAIT2 {
        let status = prepare_timeout(request, memory, code, args[3], false, now);
        if status != 0 { return status; }
        request.timeout = 0; // epoll_pwait2 takes a const timespec.
    } else {
        let timeout = (args[3] & 0xffffffff) as! i32;
        if timeout >= 0 { request.deadline = now + min(timeout as i64, MAX_TIME - now); }
    }
    if operation == knix_abi::SYS_EPOLL_WAIT { return 0; }
    return prepare_mask(request, memory, code, args[4], args[5]);
}

fn prepare(request: Request&, memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
           table: const knix_resources::DescriptorTable&, operation: u64, args: const u64[:], now: i64) -> i64 {
    request = Request {};
    if operation == knix_abi::SYS_POLL || operation == knix_abi::SYS_PPOLL {
        return prepare_poll(request, memory, code, table.allocation_limit, operation, args, now);
    }
    if operation == knix_abi::SYS_SELECT || operation == knix_abi::SYS_PSELECT6 {
        return prepare_select(request, memory, code, table.allocation_limit, operation, args, now);
    }
    return prepare_event_poll(request, memory, code, table, operation, args, now);
}

fn update_timeout(request: const Request&, memory: const knix_execution::GuestMemory&, now: i64) {
    let pointer = request.timeout;
    if pointer == 0 || request.timeout_ns == 0 ||
       knix_execution::accessible(memory, knix_execution::GuestAddress { pointer }, knix_execution::CAN_WRITE) < knix_ready_abi::TIME_BYTES { return; }
    let remaining = max(0, request.deadline - now) as u64;
    // Round the wait up to the scheduler's tick and never increase the caller's timeout.
    let nanos = min(request.timeout_ns, remaining * NS_PER_MS);
    var bytes: u8[knix_ready_abi::TIME_BYTES] = [0; knix_ready_abi::TIME_BYTES];
    knix_linux_clock::encode_time(bytes[..], nanos as i64, request.microseconds);
    knix_win::copy_native_bytes(pointer, bytes[0], knix_ready_abi::TIME_BYTES as u64);
}

fn reply(request: const Request&, report: const Report&, memory: const knix_execution::GuestMemory&) -> i64 {
    if request.kind == .Poll {
        for index in request.count {
            let pointer = request.poll_address + (index * knix_ready_abi::POLLFD_BYTES + 6) as u64;
            if knix_execution::accessible(memory, knix_execution::GuestAddress { pointer }, knix_execution::CAN_WRITE) < 2 {
                return knix_abi::ERR_FAULT;
            }
            let events: u64 = report.events[index];
            knix_win::copy_native_words(pointer, events, 2);
        }
    } else if request.set_bytes != 0 {
        for pointer, direction in request.set_addresses {
            if pointer == 0 { continue; }
            if knix_execution::accessible(memory, knix_execution::GuestAddress { pointer }, knix_execution::CAN_WRITE) < (request.set_bytes as u64) {
                return knix_abi::ERR_FAULT;
            }
            knix_win::copy_native_word_slice(pointer, report.sets[direction * knix_resources::FD_WORDS..], request.set_bytes as u64);
        }
    }
    return report.count;
}

fn resolve(request: const Request&, memory: const knix_execution::GuestMemory&, table: const knix_resources::DescriptorTable&,
           pipes: const knix_pipes::Pipes&, terminals: const knix_terminals::Terminals&,
           sockets: const knix_unix_sockets::UnixSockets&,
           polls: knix_event_polls::EventPolls&, pending_signals: u64, now: i64, interrupted: bool,
           net_events: const u32[:] = []) -> i64 {
    if request.kind == .EventPoll {
        let result = knix_windows_event_polls::receive(polls, table, request.event_poll, request.count, memory,
                                                      request.poll_address, pending_signals);
        if result != 0 { return result; }
        if interrupted { return knix_abi::ERR_INTR; }
        return if request.deadline >= 0 && now >= request.deadline { 0 } else { WAIT };
    }
    var report = Report {};
    sample(request, table.entries[..], table, pipes, terminals, sockets, polls, pending_signals, report, net_events);
    knix_windows_ready_sources::discard_unready(polls, report.unready_polls);
    let result = if report.count != 0 { report.count }
                 else if interrupted { knix_abi::ERR_INTR }
                 else if request.deadline >= 0 && now >= request.deadline { 0 } else { WAIT };
    if result == WAIT { return result; }
    let status = if result >= 0 { reply(request, report, memory) } else { result };
    update_timeout(request, memory, now);
    return status;
}
