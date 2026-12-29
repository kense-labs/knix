import std;
import application.file_calls;
import application.windows_code;
import application.windows_ready_sources;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.resources.descriptor_table;
import domain.resources.event_polls;
import domain.resources.device_nodes;
import domain.resources.pipes;
import domain.resources.terminals;
import domain.resources.unix_sockets;
import platform.windows_api;
import shim.elf64;
import shim.linux_stat;
import shim.linux_x86_64.readiness;
import shim.linux_x86_64.syscall;
import shim.linux_x86_64.workspace;
import shim.x86_64.code_map;

namespace knix_windows_event_polls;

struct SignalPoll {
    pid: i32 = 0,
    arrivals: u64 = 0,
}

fn create(table: knix_resources::DescriptorTable&, operation: u64, argument: u64) -> i64 {
    let flags = argument & 0xffffffff;
    if operation == knix_abi::SYS_EPOLL_CREATE {
        if (flags as! i32) <= 0 { return knix_abi::ERR_INVAL; }
    } else if (flags & ~knix_io::O_CLOEXEC) != 0 { return knix_abi::ERR_INVAL; }
    let close_on_exec = operation == knix_abi::SYS_EPOLL_CREATE1 && flags != 0;
    return knix_io::fd_result(knix_resources::open_resource(table, .EventPoll, 0, close_on_exec, 2));
}

fn control(polls: knix_event_polls::EventPolls&, table: const knix_resources::DescriptorTable&,
           memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
           epfd: u64, operation: u64, fd: u64, address: u64, signals: SignalPoll, pending_signals: u64) -> i64 {
    let owner = knix_resources::slot(table, knix_resources::GuestFd { (epfd & 0xffffffff) as i64 });
    let descriptor = (fd & 0xffffffff) as i64;
    let target = knix_resources::slot(table, knix_resources::GuestFd { descriptor });
    if owner < 0 || target < 0 { return knix_abi::ERR_BADF; }
    if (table.descriptions[target].status_flags & knix_workspace_abi::O_PATH) != 0 { return knix_abi::ERR_BADF; }
    if owner == target || table.descriptions[owner].kind != .EventPoll { return knix_abi::ERR_INVAL; }
    let kind = table.descriptions[target].kind;
    if kind == .File || kind == .Directory || kind == .DeviceDirectory ||
       kind == .WorkspaceFile || kind == .WorkspaceDirectory || kind == .MemFd ||
       (kind == .Character && table.descriptions[target].resource != knix_devices::RANDOM) {
        return knix_abi::ERR_PERM;
    }
    let index = knix_event_polls::find(polls, owner, descriptor, target);
    if operation == knix_ready_abi::EPOLL_CTL_DEL {
        if index < 0 { return knix_abi::ERR_NOENT; }
        knix_event_polls::remove(polls, index);
        return 0;
    }
    if operation != knix_ready_abi::EPOLL_CTL_ADD && operation != knix_ready_abi::EPOLL_CTL_MOD { return knix_abi::ERR_INVAL; }
    let width = knix_ready_abi::EPOLL_EVENT_BYTES as u64;
    if knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_READ) < width {
        return knix_abi::ERR_FAULT;
    }
    var bytes: u8[knix_ready_abi::EPOLL_EVENT_BYTES] = [0; knix_ready_abi::EPOLL_EVENT_BYTES];
    knix_windows_code::read(code, address, bytes[..]);
    let interest = knix_elf::le32(bytes[..], 0);
    let exclusive = (interest & knix_ready_abi::EPOLL_EXCLUSIVE) != 0;
    if exclusive {
        let allowed = knix_ready_abi::EPOLL_EXCLUSIVE | knix_ready_abi::EPOLL_EDGE |
                      knix_ready_abi::POLLIN | knix_ready_abi::POLLOUT | knix_ready_abi::POLLERR | knix_ready_abi::POLLHUP;
        if operation != knix_ready_abi::EPOLL_CTL_ADD || kind != .NetSocket || (interest & ~allowed) != 0 {
            return knix_abi::ERR_INVAL;
        }
    }
    if operation == knix_ready_abi::EPOLL_CTL_MOD && index >= 0 && polls.registrations[index].exclusive {
        return knix_abi::ERR_INVAL;
    }
    let nested = kind == .EventPoll;
    var watch = knix_event_polls::Registration {
        owner: owner, owner_identity: table.descriptions[owner].identity,
        descriptor: descriptor, target: target, target_identity: table.descriptions[target].identity, nested: nested,
        interest: interest | knix_ready_abi::POLLERR | knix_ready_abi::POLLHUP,
        edge: (interest & knix_ready_abi::EPOLL_EDGE) != 0,
        oneshot: (interest & knix_ready_abi::EPOLL_ONESHOT) != 0,
        data: knix_elf::le64(bytes[..], 4), exclusive: exclusive,
    };
    if kind == .SignalFd {
        watch.signal_group = signals.pid;
        watch.seen_reads = signals.arrivals;
        if index >= 0 {
            let old = polls.registrations[index];
            watch.signal_group = old.signal_group;
            watch.seen_reads = old.seen_reads;
            watch.current = old.current & watch.interest;
            if watch.current != 0 { watch.order = old.order; }
            if watch.current == 0 { watch.order = 0; }
        }
    }
    var installed = index;
    if operation == knix_ready_abi::EPOLL_CTL_ADD {
        if index >= 0 { return knix_abi::ERR_EXIST; }
        if polls.registrations.len == knix_event_polls::WATCH_LIMIT { return knix_abi::ERR_NOSPC; }
        if nested && !knix_event_polls::permits_nesting(polls, owner, target) { return knix_abi::ERR_LOOP; }
        installed = polls.registrations.len;
        polls.registrations.push(watch);
    } else {
        if index < 0 { return knix_abi::ERR_NOENT; }
        polls.registrations[index] = watch;
    }
    if kind == .SignalFd && knix_windows_ready_sources::signal_visible(table, watch, pending_signals) {
        knix_event_polls::notify(polls, installed, knix_ready_abi::READABLE);
    }
    return 0;
}

fn refresh(polls: knix_event_polls::EventPolls&, table: const knix_resources::DescriptorTable&,
           pipes: const knix_pipes::Pipes&, terminals: const knix_terminals::Terminals&,
           sockets: const knix_unix_sockets::UnixSockets&, signals: const SignalPoll[:],
           net_events: const u32[:] = [], net_gen: const u64[:] = []) {
    if polls.registrations.len == 0 { return; }
    knix_event_polls::purge(polls, table);
    var nested = false;
    for watch, index in polls.registrations {
        if watch.nested { nested = true; }
        else { refresh_watch(polls, table, pipes, terminals, sockets, index, signals, net_events, net_gen); }
    }
    if !nested { return; }
    // Each pass propagates readiness through another event set in the bounded acyclic graph.
    for level in knix_event_polls::MAX_LINKS {
        for watch, index in polls.registrations {
            if watch.nested { refresh_watch(polls, table, pipes, terminals, sockets, index, signals, net_events, net_gen); }
        }
    }
}

fn refresh_watch(polls: knix_event_polls::EventPolls&, table: const knix_resources::DescriptorTable&,
                 pipes: const knix_pipes::Pipes&, terminals: const knix_terminals::Terminals&,
                 sockets: const knix_unix_sockets::UnixSockets&, index: i64,
                 signals: const SignalPoll[:],
                 net_events: const u32[:] = [], net_gen: const u64[:] = []) {
    let watch = polls.registrations[index];
    if !watch.enabled { return; }
    if watch.signal_group != 0 {
        for group in signals {
            if group.pid != watch.signal_group || group.arrivals == watch.seen_reads { continue; }
            // A signal wakes the registered wait queue. Readiness is sampled by the waiter.
            polls.registrations[index].seen_reads = group.arrivals;
            knix_event_polls::notify(polls, index, knix_ready_abi::READABLE);
            break;
        }
        return;
    }
    let events = if watch.nested {
        if knix_event_polls::pending(polls, watch.target) { knix_ready_abi::READABLE } else { 0 }
    } else { knix_windows_ready_sources::events(table, pipes, terminals, sockets, polls, watch.target, false, 0, net_events) };
    let reads, writes = knix_windows_ready_sources::generations(table, pipes, terminals, sockets, polls, watch.target, net_gen);
    if table.descriptions[watch.target].kind == .EventCounter {
        // eventfd wakeups carry the operation's poll key, then the waiter samples all ready bits.
        let wake = (if reads != watch.seen_reads { knix_ready_abi::POLLIN } else { 0 }) |
                   (if writes != watch.seen_writes { knix_ready_abi::POLLOUT } else { 0 });
        knix_event_polls::refresh(polls, index, events, 0, 0, reads, writes, wake);
        return;
    }
    knix_event_polls::refresh(polls, index, events, knix_ready_abi::READABLE, knix_ready_abi::WRITABLE, reads, writes);
}

fn receive(polls: knix_event_polls::EventPolls&, table: const knix_resources::DescriptorTable&, fd: i64, limit: i64,
           memory: const knix_execution::GuestMemory&, address: u64, pending_signals: u64) -> i64 {
    let through = polls.sequence;
    let width = knix_ready_abi::EPOLL_EVENT_BYTES as u64;
    var count: i64 = 0;
    while count < limit {
        let index = knix_event_polls::next(polls, fd, through);
        if index < 0 { break; }
        let watch = polls.registrations[index];
        let ready = if watch.nested {
            knix_windows_ready_sources::pending_event_poll(table, polls, watch.target, pending_signals)
        } else { knix_windows_ready_sources::signal_visible(table, watch, pending_signals) };
        if !ready {
            if watch.nested {
                var bits = knix_resources::DescriptorBits {};
                knix_resources::bits_set(bits, watch.target);
                knix_windows_ready_sources::discard_unready(polls, bits);
            }
            polls.registrations[index].order = 0;
            continue;
        }
        let pointer = address + (count as u64) * width;
        if knix_execution::accessible(memory, knix_execution::GuestAddress { pointer }, knix_execution::CAN_WRITE) < width {
            return if count == 0 { knix_abi::ERR_FAULT } else { count };
        }
        var bytes: u8[knix_ready_abi::EPOLL_EVENT_BYTES] = [0; knix_ready_abi::EPOLL_EVENT_BYTES];
        knix_stat::put_field(bytes[..], 0, watch.current, 4);
        knix_stat::put_field(bytes[..], 4, watch.data, 8);
        knix_win::copy_native_bytes(pointer, bytes[0], width);
        knix_event_polls::delivered(polls, index);
        count += 1;
    }
    return count;
}
