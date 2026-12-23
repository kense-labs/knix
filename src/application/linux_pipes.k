import std;
import os;
import application.file_calls;
import application.linux_net;
import application.guest_memory;
import domain.execution.address_space;
import domain.execution.clock_wait;
import domain.execution.page_arena;
import domain.execution.process_group;
import domain.execution.signal_mask;
import domain.execution.thread_group;
import domain.execution.timer_descriptors;
import domain.execution.timers;
import domain.resources.descriptor_table;
import domain.resources.device_nodes;
import domain.resources.event_counters;
import domain.resources.event_polls;
import domain.resources.pipes;
import domain.resources.terminals;
import domain.resources.unix_sockets;
import platform.linux_ptrace;
import platform.linux_signal;
import shim.elf64;
import shim.linux_clock;
import shim.linux_stat;
import shim.linux_x86_64.readiness;
import shim.linux_x86_64.signal_fd;
import shim.linux_x86_64.syscall;

namespace knix_linux_pipes;

let WAIT: i64 = -4096;
let SIGPIPE: i32 = 13;
let MAX_IOV: i64 = 1024;
let IOV_SIZE: i64 = 16;
let MAX_RW_COUNT: u64 = 0x7ffff000;
let MAX_TIME: i64 = knix_linux_clock::MAX_TIME;
let TFD_IOC_SET_TICKS: u64 = 0x40085400;

struct PipeSpan {
    address: u64 = 0,
    size: u64 = 0,
}

struct PipeWait {
    active: bool = false,
    proc_idx: i64 = 0,
    thread_slot: i64 = 0,
    description: i64 = -1,
    operation: u64 = 0,
    address: u64 = 0,
    length: u64 = 0,
    completed: i64 = 0,
    vector_count: i64 = 0,
    expires: i64 = -1,
    observed: i64 = 0,
    writable_minimum: i64 = 1,
    event_value: u64 = knix_event_counters::INVALID_VALUE,
}

struct TtySignalNotice {
    sid: i32 = 0,
    pgid: i32 = 0,
    signals: u64 = 0,
}

enum ReadyKind { None, Poll, Select, EventPoll }

struct ReadyWatch {
    descriptor: i32 = -1,
    events: u32 = 0,
}

struct ReadyWait {
    kind: ReadyKind = ReadyKind.None,
    proc_idx: i64 = 0,
    thread_slot: i64 = 0,
    watchers: ReadyWatch[knix_resources::FD_LIMIT] = [ReadyWatch {}; knix_resources::FD_LIMIT],
    count: i64 = 0,
    poll_address: u64 = 0,
    event_poll: i64 = -1,
    set_addresses: u64[3] = [0; 3],
    sets: u64[3 * knix_resources::FD_WORDS] = [0; 3 * knix_resources::FD_WORDS],
    set_bytes: i64 = 0,
    deadline: i64 = -1,
    rem_addr: u64 = 0,
    is_relative_sleep: bool = false,
    use_mask: bool = false,
    previous_mask: u64 = 0,
}

struct ReadyReport {
    count: i64 = 0,
    events: u16[knix_resources::FD_LIMIT] = [0; knix_resources::FD_LIMIT],
    sets: u64[3 * knix_resources::FD_WORDS] = [0; 3 * knix_resources::FD_WORDS],
}

struct SignalFdBox {
    pending: knix_execution::PendingSignal[..32] = [],
    arrivals: u64 = 0,
    has_fd: bool = false,
}

root struct PipeRuntime {
    net_events: u32[knix_linux_net::MAX_NET_SOCKETS] = [0;knix_linux_net::MAX_NET_SOCKETS],
    polls: knix_event_polls::EventPolls = knix_event_polls::EventPolls {},
    timers: knix_timer_descriptors::Timer[knix_resources::FD_LIMIT] =
        [knix_timer_descriptors::Timer {}; knix_resources::FD_LIMIT],
    sigfds: SignalFdBox[knix_execution::PROCESS_LIMIT] = [SignalFdBox {}; knix_execution::PROCESS_LIMIT],
    tty_notices: TtySignalNotice[..16] = [],
    waits: PipeWait[>..] = [],
    vectors: PipeSpan[>..] = [],
    ready_waits: ReadyWait[>..] = [],
    reply_restart: u64[knix_execution::THREAD_LIMIT] = [0; knix_execution::THREAD_LIMIT],
    active_waits: i64 = 0,
    active_ready: i64 = 0,
}

fn has_waits(rt: const PipeRuntime&) -> bool {
    return rt.active_waits > 0 || rt.active_ready > 0;
}

fn alloc_pipe_wait(rt: PipeRuntime&, preferred: i64) -> i64 {
    if preferred >= 0 && preferred < rt.waits.len && !rt.waits[preferred].active { return preferred; }
    for i in rt.waits.len {
        if !rt.waits[i].active { return i; }
    }
    if rt.waits.len < knix_execution::THREAD_LIMIT {
        rt.waits.push(PipeWait {});
        return rt.waits.len - 1;
    }
    return -1;
}

fn alloc_ready_wait(rt: PipeRuntime&, preferred: i64) -> i64 {
    if preferred >= 0 && preferred < rt.ready_waits.len && rt.ready_waits[preferred].kind == .None { return preferred; }
    for i in rt.ready_waits.len {
        if rt.ready_waits[i].kind == .None { return i; }
    }
    if rt.ready_waits.len < knix_execution::THREAD_LIMIT {
        rt.ready_waits.push(ReadyWait {});
        return rt.ready_waits.len - 1;
    }
    return -1;
}

fn is_readiness_call(call: u64) -> bool {
    return call == knix_abi::SYS_POLL || call == knix_abi::SYS_PPOLL ||
           call == knix_abi::SYS_SELECT || call == knix_abi::SYS_PSELECT6 ||
           call == knix_abi::SYS_EPOLL_WAIT || call == knix_abi::SYS_EPOLL_PWAIT ||
           call == knix_abi::SYS_EPOLL_PWAIT2 ||
           call == knix_abi::SYS_NANOSLEEP || call == knix_abi::SYS_CLOCK_NANOSLEEP;
}

fn epoll_layout(machine: u16) -> i64, i64 {
    if machine == knix_elf::AARCH64 { return 16, 8; }
    return 12, 4;
}

fn create_pipe(pid: i32, memory: const knix_execution::GuestMemory&, table: knix_resources::DescriptorTable&,
               pipes: knix_pipes::Pipes&, pair_addr: u64, flags: u64) -> i64 {
    if (flags & ~(knix_io::O_CLOEXEC | knix_io::O_NONBLOCK)) != 0 { return knix_abi::ERR_INVAL; }
    if knix_execution::accessible(memory, knix_execution::GuestAddress { pair_addr }, knix_execution::CAN_WRITE) < 8 {
        return knix_abi::ERR_FAULT;
    }
    let pipe = knix_pipes::unused_slot(table);
    if pipe < 0 { return knix_abi::ERR_MFILE; }
    let cloexec = (flags & knix_io::O_CLOEXEC) != 0;
    let status = flags & knix_io::O_NONBLOCK;
    let reader = knix_resources::open_resource(table, .PipeRead, pipe, cloexec, status);
    if reader < 0 { return knix_abi::ERR_MFILE; }
    let writer = knix_resources::open_resource(table, .PipeWrite, pipe, cloexec, status | 1);
    if writer < 0 {
        knix_resources::close_descriptor(table, knix_resources::GuestFd { reader });
        return knix_abi::ERR_MFILE;
    }
    var raw: u8[8] = [0; 8];
    knix_stat::put_field(raw[..], 0, reader as u64, 4);
    knix_stat::put_field(raw[..], 4, writer as u64, 4);
    if knix_memory::write(pid, pair_addr, raw[..]) != 8 {
        knix_resources::close_descriptor(table, knix_resources::GuestFd { reader });
        knix_resources::close_descriptor(table, knix_resources::GuestFd { writer });
        return knix_abi::ERR_FAULT;
    }
    knix_pipes::reset(pipes, pipe);
    return 0;
}

fn pipe_endpoint(table: const knix_resources::DescriptorTable&, call: u64, fd_raw: u64) -> i64 {
    if call != knix_abi::SYS_READ && call != knix_abi::SYS_READV &&
       call != knix_abi::SYS_WRITE && call != knix_abi::SYS_WRITEV { return -1; }
    let desc_idx = knix_resources::slot(table, knix_resources::GuestFd { (fd_raw & 0xffffffff) as i64 });
    if desc_idx < 0 { return -1; }
    let kind = table.descriptions[desc_idx].kind;
    if kind == .SignalFd {
        return if call == knix_abi::SYS_READ || call == knix_abi::SYS_READV { desc_idx } else { -1 };
    }
    return if knix_resources::is_pipe(kind) || knix_resources::is_terminal(kind) ||
              kind == .EventCounter || kind == .TimerFd { desc_idx } else { -1 };
}

fn sigfd_pending_mask(rt: const PipeRuntime&, proc_idx: i64) -> u64 {
    if proc_idx < 0 || proc_idx >= knix_execution::PROCESS_LIMIT { return 0; }
    var mask: u64 = 0;
    for item in rt.sigfds[proc_idx].pending {
        if item.number > 0 && (item.number as u64) <= knix_execution::SIGNAL_COUNT {
            mask |= knix_execution::signal_bit(item.number);
        }
    }
    return mask;
}

fn sigfd_watches(table: const knix_resources::DescriptorTable&,
                 bindings: const knix_resources::DescriptorBindings&,
                 use_live_table: bool, sig: i32) -> bool {
    if sig <= 0 || (sig as u64) > knix_execution::SIGNAL_COUNT { return false; }
    return (sigfd_watch_mask(table, bindings, use_live_table) & knix_execution::signal_bit(sig)) != 0;
}

fn sigfd_watch_mask(table: const knix_resources::DescriptorTable&,
                    bindings: const knix_resources::DescriptorBindings&,
                    use_live_table: bool) -> u64 {
    var mask: u64 = 0;
    for i in knix_resources::FD_LIMIT {
        let desc = if use_live_table { table.entries[i] } else { bindings.entries[i] };
        if desc >= 0 && table.descriptions[desc].kind == .SignalFd {
            mask |= table.descriptions[desc].signal_mask;
        }
    }
    return mask;
}

fn enqueue_sigfd(rt: PipeRuntime&, proc_idx: i64, item: knix_execution::PendingSignal) -> bool {
    if proc_idx < 0 || proc_idx >= knix_execution::PROCESS_LIMIT { return false; }
    if item.number <= 0 || (item.number as u64) > knix_execution::SIGNAL_COUNT { return false; }
    let box: SignalFdBox& = rt.sigfds[proc_idx];
    if item.number < knix_execution::REALTIME_FIRST {
        for existing in box.pending {
            if existing.number == item.number { return true; }
        }
    }
    if box.pending.len >= 32 { return false; }
    box.pending.push(item);
    box.arrivals += 1;
    return true;
}

fn remove_sigfd_at(box: SignalFdBox&, index: i64) {
    for i in box.pending.len - index - 1 { box.pending[index + i] = box.pending[index + i + 1]; }
    box.pending.pop();
}

fn find_sigfd_match(box: const SignalFdBox&, mask: u64) -> i64 {
    var best: i64 = -1;
    var best_private = false;
    var best_num: i32 = 65;
    for item, idx in box.pending {
        if item.number <= 0 || (item.number as u64) > knix_execution::SIGNAL_COUNT { continue; }
        if (knix_execution::signal_bit(item.number) & mask) == 0 { continue; }
        let priv = !item.process_directed;
        if best < 0 || (priv && !best_private) || (priv == best_private && item.number < best_num) {
            best_private = priv;
            best_num = item.number;
            best = idx;
        }
    }
    return best;
}

fn flush_unblocked_sigfd(target_tid: i32, host_group: i32, actions: const knix_execution::SignalActions&,
                         rt: PipeRuntime&, proc_idx: i64) {
    if proc_idx < 0 || proc_idx >= knix_execution::PROCESS_LIMIT { return; }
    let box: SignalFdBox& = rt.sigfds[proc_idx];
    if box.pending.len == 0 { return; }
    var cur_mask: u64 = 0;
    if knix_ptrace::get_mask(target_tid, cur_mask) < 0 { return; }
    var i: i64 = 0;
    while i < box.pending.len {
        let sig = box.pending[i].number;
        if (knix_execution::signal_bit(sig) & cur_mask) == 0 {
            remove_sigfd_at(box, i);
            if !knix_execution::discard_signal(actions, sig) {
                knix_linux_signal::send(host_group, target_tid, sig);
            }
        } else {
            i += 1;
        }
    }
}

fn signalfd_configure(pid: i32, proc_idx: i64, memory: const knix_execution::GuestMemory&,
                      table: knix_resources::DescriptorTable&, rt: PipeRuntime&,
                      fd_raw: u64, mask_addr: u64, mask_size: u64, flags: u64) -> i64 {
    if mask_size != 8 { return knix_abi::ERR_INVAL; }
    if (flags & ~(knix_io::O_CLOEXEC | knix_io::O_NONBLOCK)) != 0 { return knix_abi::ERR_INVAL; }
    if mask_addr == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { mask_addr }, knix_execution::CAN_READ) < 8 {
        return knix_abi::ERR_FAULT;
    }
    var raw: u8[8] = [0; 8];
    if knix_memory::read(pid, mask_addr, raw[..]) != 8 { return knix_abi::ERR_FAULT; }
    let mask = knix_execution::signal_mask_after(0, knix_elf::le64(raw[..], 0), knix_execution::SET_MASK);
    let fd = (fd_raw & 0xffffffff) as! i32;
    if fd == -1 {
        let cloexec = (flags & knix_io::O_CLOEXEC) != 0;
        let status = 2 | (flags & knix_io::O_NONBLOCK);
        let opened = knix_resources::open_resource(table, .SignalFd, 0, cloexec, status);
        if opened < 0 { return knix_io::fd_result(opened); }
        let desc = knix_resources::slot(table, knix_resources::GuestFd { opened });
        table.descriptions[desc].signal_mask = mask;
        rt.sigfds[proc_idx].has_fd = true;
        rt.sigfds[proc_idx].arrivals += 1;
        return opened;
    }
    let desc = knix_resources::slot(table, knix_resources::GuestFd { fd });
    if desc < 0 { return knix_abi::ERR_BADF; }
    if table.descriptions[desc].kind != .SignalFd { return knix_abi::ERR_INVAL; }
    table.descriptions[desc].signal_mask = mask;
    rt.sigfds[proc_idx].has_fd = true;
    rt.sigfds[proc_idx].arrivals += 1;
    return fd as i64;
}

fn eventfd_create(table: knix_resources::DescriptorTable&, call: u64, initval: u64, flags_raw: u64) -> i64 {
    let flags = if call == knix_abi::SYS_EVENTFD2 { flags_raw & 0xffffffff } else { 0 };
    if (flags & ~(1 | knix_io::O_NONBLOCK | knix_io::O_CLOEXEC)) != 0 { return knix_abi::ERR_INVAL; }
    let cloexec = (flags & knix_io::O_CLOEXEC) != 0;
    let status = (flags & knix_io::O_NONBLOCK) | 2;
    let fd = knix_resources::open_resource(table, .EventCounter, 0, cloexec, status);
    if fd < 0 { return knix_io::fd_result(fd); }
    let desc_idx = knix_resources::slot(table, knix_resources::GuestFd { fd });
    table.descriptions[desc_idx].event_counter = knix_event_counters::Counter {
        count: initval & 0xffffffff,
        semaphore: (flags & 1) != 0,
    };
    return fd;
}

fn timer_clock_now(clock: knix_execution::GuestClock) -> i64 {
    return if clock == .Realtime { time_ns() } else { clock_ns() };
}

fn publish_timer(file: knix_resources::OpenFileDescription&, timer: const knix_timer_descriptors::Timer&) {
    file.timer_ready = timer.ticks != 0;
    file.timer_notifications = timer.notifications;
}

fn timerfd_create(table: knix_resources::DescriptorTable&, rt: PipeRuntime&, clock_raw: u64, flags_raw: u64) -> i64 {
    let clock_id = (clock_raw & 0xffffffff) as! i32;
    let flags = flags_raw & 0xffffffff;
    if (flags & ~(knix_io::O_NONBLOCK | knix_io::O_CLOEXEC)) != 0 { return knix_abi::ERR_INVAL; }
    if clock_id == 8 || clock_id == 9 { return knix_abi::ERR_PERM; }
    if clock_id != 0 && clock_id != 1 && clock_id != 7 { return knix_abi::ERR_INVAL; }
    let cloexec = (flags & knix_io::O_CLOEXEC) != 0;
    let status = 2 | (flags & knix_io::O_NONBLOCK);
    let fd = knix_resources::open_resource(table, .TimerFd, 0, cloexec, status);
    if fd < 0 { return knix_io::fd_result(fd); }
    let desc_idx = knix_resources::slot(table, knix_resources::GuestFd { fd });
    let clock: knix_execution::GuestClock = if clock_id == 0 { .Realtime } else if clock_id == 7 { .Boottime } else { .Monotonic };
    table.descriptions[desc_idx].resource = desc_idx;
    rt.timers[desc_idx] = knix_timer_descriptors::Timer { clock: clock };
    return fd;
}

fn refresh_timers(table: knix_resources::DescriptorTable&, rt: PipeRuntime&, _now: i64) {
    for i in knix_resources::FD_LIMIT {
        if table.descriptions[i].references == 0 || table.descriptions[i].kind != .TimerFd { continue; }
        let t: knix_timer_descriptors::Timer& = rt.timers[i];
        if t.expired || t.schedule.deadline < 0 { continue; }
        if knix_timer_descriptors::expire(t, timer_clock_now(t.schedule.clock)) {
            publish_timer(table.descriptions[i], t);
        }
    }
}

fn encode_itimerspec(out: u8[:], interval_ns: i64, remaining_ns: i64) {
    for i in 32 { out[i] = 0; }
    let isec = if interval_ns > 0 { interval_ns / knix_linux_clock::NANOS_PER_SECOND } else { 0 };
    let insec = if interval_ns > 0 { interval_ns % knix_linux_clock::NANOS_PER_SECOND } else { 0 };
    let vsec = if remaining_ns > 0 { remaining_ns / knix_linux_clock::NANOS_PER_SECOND } else { 0 };
    let vnsec = if remaining_ns > 0 { remaining_ns % knix_linux_clock::NANOS_PER_SECOND } else { 0 };
    knix_stat::put_field(out, 0, isec as! u64, 8);
    knix_stat::put_field(out, 8, insec as! u64, 8);
    knix_stat::put_field(out, 16, vsec as! u64, 8);
    knix_stat::put_field(out, 24, vnsec as! u64, 8);
}

fn timerfd_settime(pid: i32, memory: const knix_execution::GuestMemory&, table: knix_resources::DescriptorTable&,
                   rt: PipeRuntime&, fd_raw: u64, flags: u64, new_addr: u64, old_addr: u64, _now: i64) -> i64 {
    if new_addr == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { new_addr }, knix_execution::CAN_READ) < 32 {
        return knix_abi::ERR_FAULT;
    }
    var raw: u8[32] = [0; 32];
    if knix_memory::read(pid, new_addr, raw[..]) != 32 { return knix_abi::ERR_FAULT; }
    let int_ns = knix_linux_clock::decode_duration(raw[0..16], false);
    let val_ns = knix_linux_clock::decode_duration(raw[16..32], false);
    if int_ns < 0 || val_ns < 0 || (flags & ~3) != 0 { return knix_abi::ERR_INVAL; }
    let desc_idx = knix_resources::slot(table, knix_resources::GuestFd { (fd_raw & 0xffffffff) as i64 });
    if desc_idx < 0 { return knix_abi::ERR_BADF; }
    if table.descriptions[desc_idx].kind != .TimerFd { return knix_abi::ERR_INVAL; }
    let t: knix_timer_descriptors::Timer& = rt.timers[desc_idx];
    let old_now = timer_clock_now(t.schedule.clock);
    let old_interval = t.schedule.interval;
    let old_rem = knix_timers::remaining(t.schedule, old_now);
    let absolute = (flags & 1) != 0;
    let clock = if t.clock == .Realtime && !absolute { knix_execution::GuestClock.Monotonic } else { t.clock };
    let cur_ns = if clock == t.schedule.clock { old_now } else { timer_clock_now(clock) };
    knix_timer_descriptors::configure(t, clock, cur_ns, val_ns, int_ns, absolute, false, knix_timer_descriptors::ClockStamp {});
    knix_timer_descriptors::expire(t, cur_ns);
    publish_timer(table.descriptions[desc_idx], t);
    if old_addr != 0 {
        if knix_execution::accessible(memory, knix_execution::GuestAddress { old_addr }, knix_execution::CAN_WRITE) < 32 {
            return knix_abi::ERR_FAULT;
        }
        var old_raw: u8[32] = [0; 32];
        encode_itimerspec(old_raw[..], old_interval, old_rem);
        if knix_memory::write(pid, old_addr, old_raw[..]) != 32 { return knix_abi::ERR_FAULT; }
    }
    return 0;
}

fn timerfd_gettime(pid: i32, memory: const knix_execution::GuestMemory&, table: knix_resources::DescriptorTable&,
                   rt: PipeRuntime&, fd_raw: u64, cur_addr: u64, _now: i64) -> i64 {
    let desc_idx = knix_resources::slot(table, knix_resources::GuestFd { (fd_raw & 0xffffffff) as i64 });
    if desc_idx < 0 { return knix_abi::ERR_BADF; }
    if table.descriptions[desc_idx].kind != .TimerFd { return knix_abi::ERR_INVAL; }
    if cur_addr == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { cur_addr }, knix_execution::CAN_WRITE) < 32 {
        return knix_abi::ERR_FAULT;
    }
    let t: knix_timer_descriptors::Timer& = rt.timers[desc_idx];
    let cur_ns = timer_clock_now(t.schedule.clock);
    knix_timer_descriptors::expire(t, cur_ns);
    knix_timer_descriptors::rearm(t, cur_ns);
    publish_timer(table.descriptions[desc_idx], t);
    var out: u8[32] = [0; 32];
    encode_itimerspec(out[..], t.schedule.interval, knix_timers::remaining(t.schedule, cur_ns));
    return if knix_memory::write(pid, cur_addr, out[..]) == 32 { 0 } else { knix_abi::ERR_FAULT };
}

fn timerfd_set_ticks(pid: i32, memory: const knix_execution::GuestMemory&, table: knix_resources::DescriptorTable&,
                     rt: PipeRuntime&, fd_raw: u64, arg_addr: u64) -> i64 {
    if arg_addr == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { arg_addr }, knix_execution::CAN_READ) < 8 {
        return knix_abi::ERR_FAULT;
    }
    var raw: u8[8] = [0; 8];
    if knix_memory::read(pid, arg_addr, raw[..]) != 8 { return knix_abi::ERR_FAULT; }
    let ticks = knix_elf::le64(raw[..], 0);
    if ticks == 0 { return knix_abi::ERR_INVAL; }
    let desc_idx = knix_resources::slot(table, knix_resources::GuestFd { (fd_raw & 0xffffffff) as i64 });
    if desc_idx < 0 { return knix_abi::ERR_BADF; }
    if table.descriptions[desc_idx].kind != .TimerFd { return knix_abi::ERR_INVAL; }
    knix_timer_descriptors::restore_ticks(rt.timers[desc_idx], ticks);
    publish_timer(table.descriptions[desc_idx], rt.timers[desc_idx]);
    return 0;
}

fn load_iov(pid: i32, memory: const knix_execution::GuestMemory&, iov_addr: u64, count: u64,
            spans: PipeSpan[>..]&) -> i64 {
    if count > (MAX_IOV as u64) { return knix_abi::ERR_INVAL; }
    if count == 0 { return 0; }
    let bytes = (count as i64) * IOV_SIZE;
    if knix_execution::accessible(memory, knix_execution::GuestAddress { iov_addr }, knix_execution::CAN_READ) < (bytes as u64) {
        return knix_abi::ERR_FAULT;
    }
    var raw: u8[>..] = [];
    raw.resize(bytes, 0);
    if knix_memory::read(pid, iov_addr, raw[..]) != bytes { return knix_abi::ERR_FAULT; }
    for i in count as i64 {
        let off = i * IOV_SIZE;
        let addr = knix_elf::le64(raw[..], off);
        let size = knix_elf::le64(raw[..], off + 8);
        if size > 0x7fffffffffffffff { return knix_abi::ERR_INVAL; }
        if size > 0 && (addr >= knix_execution::USER_END || size > knix_execution::USER_END - addr) {
            return knix_abi::ERR_FAULT;
        }
        spans.push(PipeSpan { addr, size });
    }
    return 0;
}

fn save_spans(rt: PipeRuntime&, slot: i64, spans: const PipeSpan[:]) -> u64 {
    var total: u64 = 0;
    for s in spans { total = min(MAX_RW_COUNT, total + min(s.size, MAX_RW_COUNT)); }
    if total == 0 { return 0; }
    let begin = slot * MAX_IOV;
    let end = begin + spans.len;
    if rt.vectors.len < end { rt.vectors.resize(end, PipeSpan {}); }
    for s, idx in spans { rt.vectors[begin + idx] = s; }
    return total;
}

fn submit_pipe(pid: i32, group_pid: i32, proc_idx: i64, thread_slot: i64, memory: const knix_execution::GuestMemory&,
               table: knix_resources::DescriptorTable&, pipes: knix_pipes::Pipes&,
               terminals: knix_terminals::Terminals&, rt: PipeRuntime&, desc_idx: i64,
               call: u64, arg1: u64, arg2: u64, now: i64) -> i64, i64 {
    let file = table.descriptions[desc_idx];
    let reading = call == knix_abi::SYS_READ || call == knix_abi::SYS_READV;
    if file.kind == .TimerFd {
        if !reading { return knix_abi::ERR_INVAL, -1; }
        refresh_timers(table, rt, now);
    } else if knix_resources::is_terminal(file.kind) {
        let acc = file.status_flags & 3;
        if (reading && acc == 1) || (!reading && acc == 0) { return knix_abi::ERR_BADF, -1; }
    } else if file.kind != .EventCounter && file.kind != .SignalFd {
        if (reading && file.kind != .PipeRead) || (!reading && file.kind != .PipeWrite) {
            return knix_abi::ERR_BADF, -1;
        }
    }
    let wslot = alloc_pipe_wait(rt, thread_slot);
    if wslot < 0 { return knix_abi::ERR_AGAIN, -1; }
    var length = min(arg2, MAX_RW_COUNT);
    var vec_count: i64 = 0;
    let is_vec = call == knix_abi::SYS_WRITEV || call == knix_abi::SYS_READV;
    if is_vec {
        var spans: PipeSpan[>..] = [];
        let rc = load_iov(pid, memory, arg1, arg2, spans);
        if rc < 0 { return rc, -1; }
        length = save_spans(rt, wslot, spans[..]);
        vec_count = spans.len;
        if length == 0 { return 0, -1; }
    } else if arg2 > 0 && (arg1 >= knix_execution::USER_END || arg2 > knix_execution::USER_END - arg1) {
        return knix_abi::ERR_FAULT, -1;
    }
    if (file.kind == .TimerFd || (file.kind == .EventCounter && reading)) && length < 8 {
        return knix_abi::ERR_INVAL, -1;
    }
    if file.kind == .SignalFd && length < (knix_x64_signal_fd::RECORD_SIZE as u64) {
        return knix_abi::ERR_INVAL, -1;
    }
    if length == 0 {
        if file.kind == .EventCounter { return knix_abi::ERR_INVAL, -1; }
        return 0, -1;
    }
    knix_resources::retain_description(table, desc_idx);
    rt.waits[wslot] = PipeWait {
        active: true,
        proc_idx: proc_idx,
        thread_slot: thread_slot,
        description: desc_idx,
        operation: call,
        address: arg1,
        length: length,
        completed: 0,
        vector_count: vec_count,
    };
    rt.active_waits += 1;
    let res = try_pipe(pid, group_pid, wslot, memory, table, pipes, terminals, rt, now, false);
    if res == WAIT { return 0, wslot; }
    finish_pipe(rt, wslot, table);
    return res, -1;
}

fn finish_pipe(rt: PipeRuntime&, slot: i64, table: knix_resources::DescriptorTable&) {
    if !rt.waits[slot].active { return; }
    knix_resources::release_description(table, rt.waits[slot].description);
    rt.waits[slot] = PipeWait {};
    rt.active_waits -= 1;
}

fn copy_from_guest_spans(pid: i32, memory: const knix_execution::GuestMemory&,
                         spans: const PipeSpan[:], offset: u64, out: u8[:]) -> i64, bool {
    var used: i64 = 0;
    var skip = offset;
    var fault = false;
    for span in spans {
        if used == out.len { break; }
        if skip >= span.size { skip -= span.size; continue; }
        let size = min(span.size - skip, (out.len - used) as u64);
        if span.address >= knix_execution::USER_END || skip >= knix_execution::USER_END - span.address {
            fault = true;
            break;
        }
        let src = span.address + skip;
        skip = 0;
        let readable = knix_execution::accessible(memory, knix_execution::GuestAddress { src }, knix_execution::CAN_READ);
        let count = min(size, readable) as i64;
        if count > 0 {
            let got = knix_memory::read(pid, src, out[used..used + count]);
            if got <= 0 { fault = true; break; }
            used += got;
            if (got as u64) < size { fault = true; break; }
        } else {
            fault = true;
            break;
        }
    }
    return used, fault;
}

fn write_to_guest_spans(pid: i32, memory: const knix_execution::GuestMemory&,
                        spans: const PipeSpan[:], bytes: const u8[:], offset: u64 = 0) -> i64 {
    var written: i64 = 0;
    var skip = offset;
    for span in spans {
        if written == bytes.len { break; }
        if skip >= span.size { skip -= span.size; continue; }
        let want = min(span.size - skip, (bytes.len - written) as u64);
        if span.address >= knix_execution::USER_END || skip >= knix_execution::USER_END - span.address { break; }
        let dst = span.address + skip;
        skip = 0;
        let avail = knix_execution::accessible(memory, knix_execution::GuestAddress { dst }, knix_execution::CAN_WRITE);
        let count = min(want, avail) as i64;
        if count <= 0 { break; }
        let put = knix_memory::write(pid, dst, bytes[written..written + count]);
        if put <= 0 { break; }
        written += put;
        if (put as u64) < want { break; }
    }
    return written;
}

fn tty_line_signal(ev: knix_terminals::LineEvent) -> u64 {
    if ev == .Interrupt { return knix_execution::signal_bit(2); }
    if ev == .Quit { return knix_execution::signal_bit(3); }
    if ev == .Suspend { return knix_execution::signal_bit(knix_execution::SIG_TSTP as i32); }
    return 0;
}

fn try_terminal(pid: i32, memory: const knix_execution::GuestMemory&,
                table: const knix_resources::DescriptorTable&, terminals: knix_terminals::Terminals&,
                rt: PipeRuntime&, req: PipeWait&, file: knix_resources::OpenFileDescription,
                spans: const PipeSpan[:], now: i64, interrupted: bool) -> i64 {
    let index = file.resource;
    let tty: knix_terminals::Terminal& = terminals.entries[index];
    let master = file.kind == .TerminalMaster;
    let nonblock = (file.status_flags & knix_io::O_NONBLOCK) != 0;
    let base = index * knix_terminals::CAPACITY;
    if req.operation == knix_abi::SYS_READ || req.operation == knix_abi::SYS_READV {
        let available = knix_terminals::next_read(tty, master);
        if tty.hung_up || (!master && tty.input_closed && available == 0) { return 0; }
        if master && available == 0 && tty.had_slave {
            let _, slave_open = knix_terminals::ends(table, index);
            if !slave_open { return knix_abi::ERR_IO; }
        }
        if master || knix_terminals::canonical(tty) {
            if available == 0 { return if nonblock { knix_abi::ERR_AGAIN } else { WAIT }; }
        } else if !tty.input_closed {
            let minimum = min(tty.attributes.characters[knix_terminals::VMIN] as u64, req.length) as i64;
            let time = tty.attributes.characters[knix_terminals::VTIME] as i64;
            if available == 0 && minimum == 0 && time == 0 { return 0; }
            if nonblock {
                if available == 0 { return knix_abi::ERR_AGAIN; }
            } else if available < max(1, minimum) && (!interrupted || available == 0) {
                if time == 0 || (minimum != 0 && available == 0) {
                    req.expires = -1;
                    req.observed = 0;
                    return WAIT;
                }
                if req.expires < 0 || req.observed != available {
                    req.expires = now + time * 100;
                    req.observed = available;
                }
                if now < req.expires { return WAIT; }
                if available == 0 { return 0; }
            }
        }
        let storage: const u16[:] = if master { terminals.output[base..base + knix_terminals::CAPACITY] }
                                    else { terminals.input[base..base + knix_terminals::CAPACITY] };
        if !master && knix_terminals::eof_next(tty, storage) {
            let empty: u8[0] = [];
            return knix_terminals::take(tty, storage, false, empty[..]);
        }
        var max_writable: u64 = 0;
        for s in spans {
            if s.size == 0 { continue; }
            if s.address >= knix_execution::USER_END { break; }
            let avail = knix_execution::accessible(memory, knix_execution::GuestAddress { s.address }, knix_execution::CAN_WRITE);
            let step = min(s.size, avail);
            max_writable += step;
            if step < s.size { break; }
        }
        let want = min(min(req.length, available as u64), max_writable) as i64;
        if want == 0 { return knix_abi::ERR_FAULT; }
        var tmp: u8[>..] = [];
        tmp.resize(want, 0);
        let taken = knix_terminals::take(tty, storage, master, tmp[..]);
        if taken <= 0 { return taken; }
        let put = write_to_guest_spans(pid, memory, spans, tmp[..taken]);
        return if put > 0 { put } else { knix_abi::ERR_FAULT };
    }
    let _, slave_open = knix_terminals::ends(table, index);
    if tty.hung_up || (master && tty.had_slave && !slave_open) {
        return if req.completed != 0 { req.completed } else { knix_abi::ERR_IO };
    }
    let output = terminals.output[base..base + knix_terminals::CAPACITY];
    let input = terminals.input[base..base + knix_terminals::CAPACITY];
    var signals: u64 = 0;
    var err: i64 = 0;
    var buf: u8[4096] = [0; 4096];
    let budget = min(req.length, (req.completed + knix_terminals::CAPACITY) as u64);
    while (req.completed as u64) < budget {
        if !master && tty.output_paused { break; }
        let want = min(buf.len, budget - (req.completed as u64)) as i64;
        let copied, fault = copy_from_guest_spans(pid, memory, spans, req.completed as u64, buf[..want]);
        var written: i64 = 0;
        for byte in buf[..copied] {
            if master {
                let accepted, ev = knix_terminals::input_byte(tty, input, output, byte);
                if !accepted { break; }
                signals |= tty_line_signal(ev);
            } else if !knix_terminals::output_byte(tty, output, byte) {
                req.writable_minimum = if tty.output.size == knix_terminals::CAPACITY - 1 { 2 } else { 1 };
                break;
            }
            written += 1;
        }
        req.completed += written;
        if written != copied { break; }
        if fault { err = knix_abi::ERR_FAULT; break; }
    }
    if signals != 0 && tty.sid != 0 && tty.foreground > 0 && rt.tty_notices.len < 16 {
        rt.tty_notices.push(TtySignalNotice { tty.sid, tty.foreground, signals });
    }
    if err != 0 { return if req.completed != 0 { req.completed } else { err }; }
    if (req.completed as u64) == req.length { return req.completed; }
    if !nonblock { return WAIT; }
    return if req.completed != 0 { req.completed } else { knix_abi::ERR_AGAIN };
}

fn try_pipe(pid: i32, group_pid: i32, slot: i64, memory: const knix_execution::GuestMemory&,
            table: knix_resources::DescriptorTable&, pipes: knix_pipes::Pipes&,
            terminals: knix_terminals::Terminals&, rt: PipeRuntime&,
            now: i64, interrupted: bool) -> i64 {
    let req: PipeWait& = rt.waits[slot];
    let file: knix_resources::OpenFileDescription& = table.descriptions[req.description];
    let pipe = file.resource;
    let nonblock = (file.status_flags & knix_io::O_NONBLOCK) != 0;
    let single: PipeSpan[1] = [PipeSpan { req.address, req.length }];
    let begin = slot * MAX_IOV;
    let is_vec = req.operation == knix_abi::SYS_WRITEV || req.operation == knix_abi::SYS_READV;
    let spans: const PipeSpan[:] = if is_vec { rt.vectors[begin..begin + req.vector_count] } else { single[..] };

    if knix_resources::is_terminal(file.kind) {
        return try_terminal(pid, memory, table, terminals, rt, req, file, spans, now, interrupted);
    }

    if file.kind == .EventCounter {
        if req.operation == knix_abi::SYS_READ || req.operation == knix_abi::SYS_READV {
            if file.event_counter.count == 0 { return if nonblock { knix_abi::ERR_AGAIN } else { WAIT }; }
            var out: u8[8] = [0; 8];
            let taken = knix_event_counters::take(file.event_counter);
            knix_stat::put_field(out[..], 0, taken, 8);
            return if write_to_guest_spans(pid, memory, spans, out[..]) == 8 { 8 } else { knix_abi::ERR_FAULT };
        }
        for idx in (req.completed / 8)..spans.len {
            let span = spans[idx];
            let captured = req.event_value != knix_event_counters::INVALID_VALUE;
            if !captured {
                if span.size != 8 { return if req.completed != 0 { req.completed } else { knix_abi::ERR_INVAL }; }
                if knix_execution::accessible(memory, knix_execution::GuestAddress { span.address }, knix_execution::CAN_READ) < 8 {
                    return if req.completed != 0 { req.completed } else { knix_abi::ERR_FAULT };
                }
                var raw: u8[8] = [0; 8];
                if knix_memory::read(pid, span.address, raw[..]) != 8 {
                    return if req.completed != 0 { req.completed } else { knix_abi::ERR_FAULT };
                }
                let val = knix_elf::le64(raw[..], 0);
                if val == knix_event_counters::INVALID_VALUE {
                    return if req.completed != 0 { req.completed } else { knix_abi::ERR_INVAL };
                }
                req.event_value = val;
            }
            if !knix_event_counters::try_add(file.event_counter, req.event_value) {
                if captured || !nonblock { return WAIT; }
                return if req.completed != 0 { req.completed } else { knix_abi::ERR_AGAIN };
            }
            req.event_value = knix_event_counters::INVALID_VALUE;
            req.completed += 8;
        }
        return req.completed;
    }

    if file.kind == .TimerFd {
        let t: knix_timer_descriptors::Timer& = rt.timers[req.description];
        let cur_ns = timer_clock_now(t.schedule.clock);
        knix_timer_descriptors::expire(t, cur_ns);
        if t.ticks == 0 {
            publish_timer(file, t);
            return if nonblock { knix_abi::ERR_AGAIN } else { WAIT };
        }
        if t.expired && t.schedule.interval != 0 {
            knix_timer_descriptors::rearm(t, cur_ns);
        }
        let ticks = t.ticks;
        t.ticks = 0;
        t.expired = false;
        publish_timer(file, t);
        if ticks == 0 { return if nonblock { knix_abi::ERR_AGAIN } else { 0 }; }
        var out: u8[8] = [0; 8];
        knix_stat::put_field(out[..], 0, ticks, 8);
        let copied = write_to_guest_spans(pid, memory, spans, out[..]);
        return if copied <= 0 { knix_abi::ERR_FAULT } else { copied };
    }

    if file.kind == .SignalFd {
        let width = knix_x64_signal_fd::RECORD_SIZE;
        let max_records = (req.length / (width as u64)) as i64;
        var total_bytes: i64 = 0;
        for _ in max_records {
            let idx = find_sigfd_match(rt.sigfds[req.proc_idx], file.signal_mask);
            if idx < 0 {
                if total_bytes > 0 { return total_bytes; }
                return if nonblock { knix_abi::ERR_AGAIN } else { WAIT };
            }
            let sig_item = rt.sigfds[req.proc_idx].pending[idx];
            remove_sigfd_at(rt.sigfds[req.proc_idx], idx);
            var record: u8[knix_x64_signal_fd::RECORD_SIZE] = [0; knix_x64_signal_fd::RECORD_SIZE];
            knix_x64_signal_fd::write_record(record[..], sig_item);
            if write_to_guest_spans(pid, memory, spans, record[..], total_bytes as u64) != width {
                return if total_bytes == 0 { knix_abi::ERR_FAULT } else { total_bytes };
            }
            total_bytes += width;
        }
        return total_bytes;
    }

    if req.operation == knix_abi::SYS_READ || req.operation == knix_abi::SYS_READV {
        let avail = knix_pipes::available(pipes, pipe);
        if avail == 0 {
            if !knix_pipes::has_writer(pipes, table, pipe) { return 0; }
            return if nonblock { knix_abi::ERR_AGAIN } else { WAIT };
        }
        let want = min(req.length, avail as u64) as i64;
        var tmp: u8[>..] = [];
        tmp.resize(want, 0);
        // Peek into tmp first, write to guest, then consume only the bytes actually written.
        let base = pipe * knix_pipes::CAPACITY;
        let head = pipes.buffers[pipe].head;
        for i in want { tmp[i] = pipes.storage[base + ((head + i) % knix_pipes::CAPACITY)]; }
        let copied = write_to_guest_spans(pid, memory, spans, tmp[..]);
        if copied <= 0 { return knix_abi::ERR_FAULT; }
        if !knix_pipes::take(pipes, pipe, tmp[..copied]) { return knix_abi::ERR_IO; }
        return copied;
    }

    if !knix_pipes::has_end(table, pipe, .PipeRead) {
        knix_linux_signal::send(group_pid, pid, SIGPIPE);
        return if req.completed == 0 { knix_abi::ERR_PIPE } else { req.completed };
    }
    let remaining = req.length - (req.completed as u64);
    let room = (knix_pipes::CAPACITY - knix_pipes::available(pipes, pipe)) as u64;
    let atomic = req.length <= knix_pipes::ATOMIC_BYTES;
    if room == 0 || (atomic && room < remaining) {
        if !nonblock { return WAIT; }
        return if req.completed == 0 { knix_abi::ERR_AGAIN } else { req.completed };
    }
    var tmp: u8[>..] = [];
    tmp.resize(min(room, remaining) as i64, 0);
    let used, fault = copy_from_guest_spans(pid, memory, spans, req.completed as u64, tmp[..]);
    if fault && (atomic || req.completed + used == 0) { return knix_abi::ERR_FAULT; }
    if !knix_pipes::append(pipes, pipe, tmp[..used]) { return knix_abi::ERR_IO; }
    req.completed += used;
    if !fault && !nonblock && (req.completed as u64) < req.length { return WAIT; }
    return req.completed;
}

fn fd_events(table: const knix_resources::DescriptorTable&, pipes: const knix_pipes::Pipes&,
             terminals: const knix_terminals::Terminals&,
             sockets: const knix_unix_sockets::UnixSockets&, rt: const PipeRuntime&,
             desc_idx: i64, proc_idx: i64 = 0) -> u32 {
    let file = table.descriptions[desc_idx];
    if file.kind == .NetSocket {
        if file.resource < 0 || file.resource >= rt.net_events.len { return knix_ready_abi::POLLNVAL; }
        return rt.net_events[file.resource];
    }
    if file.kind == .UnixSocket {
        let r = knix_unix_sockets::socket_readiness(sockets, file.resource);
        var ev: u32 = 0;
        if r.readable { ev |= knix_ready_abi::READABLE; }
        if r.writable { ev |= knix_ready_abi::WRITABLE; }
        if r.rdhup { ev |= knix_ready_abi::POLLRDHUP; }
        if r.hup { ev |= knix_ready_abi::POLLHUP; }
        if r.err { ev |= knix_ready_abi::POLLERR; }
        return ev;
    }
    if knix_resources::is_terminal(file.kind) {
        let tty: const knix_terminals::Terminal& = terminals.entries[file.resource];
        let master = file.kind == .TerminalMaster;
        if tty.hung_up {
            return knix_ready_abi::READABLE | knix_ready_abi::WRITABLE | knix_ready_abi::POLLERR | knix_ready_abi::POLLHUP;
        }
        let available = knix_terminals::next_read(tty, master);
        var threshold: i64 = 1;
        if !master && !knix_terminals::canonical(tty) && tty.attributes.characters[knix_terminals::VTIME] == 0 {
            threshold = max(1, tty.attributes.characters[knix_terminals::VMIN] as i64);
        }
        let _, opened_slave = knix_terminals::ends(table, file.resource);
        let closed = master && tty.had_slave && !opened_slave;
        let writable = if master { !closed && tty.input.size < knix_terminals::CAPACITY }
                       else { !tty.output_paused && tty.output.size < knix_terminals::CAPACITY };
        let input_ended = !master && tty.input_closed;
        return (if available >= threshold || input_ended { knix_ready_abi::READABLE } else { 0 }) |
               (if writable { knix_ready_abi::WRITABLE } else { 0 }) |
               (if closed || input_ended { knix_ready_abi::POLLHUP } else { 0 });
    }
    if file.kind == .EventPoll {
        return if pending_event_poll(table, rt.polls, desc_idx, sigfd_pending_mask(rt, proc_idx)) { knix_ready_abi::READABLE } else { 0 };
    }
    if file.kind == .SignalFd {
        return if (file.signal_mask & sigfd_pending_mask(rt, proc_idx)) != 0 { knix_ready_abi::READABLE } else { 0 };
    }
    if file.kind == .PidFd {
        if file.pid_state == .Reaped { return knix_ready_abi::READABLE | knix_ready_abi::POLLHUP; }
        return if file.pid_state == .Exited { knix_ready_abi::READABLE } else { 0 };
    }
    if file.kind == .TimerFd { return if file.timer_ready { knix_ready_abi::POLLIN } else { 0 }; }
    if file.kind == .EventCounter {
        let r = if file.event_counter.count != 0 { knix_ready_abi::POLLIN } else { 0 };
        let w = if knix_event_counters::has_room(file.event_counter, 1) { knix_ready_abi::POLLOUT } else { 0 };
        return r | w;
    }
    if file.kind == .PipeRead {
        let buffered = knix_pipes::available(pipes, file.resource) != 0;
        let writer = knix_pipes::has_writer(pipes, table, file.resource);
        return (if buffered { knix_ready_abi::READABLE } else { 0 }) | (if writer { 0 } else { knix_ready_abi::POLLHUP });
    }
    if file.kind == .PipeWrite {
        let room = knix_pipes::available(pipes, file.resource) < knix_pipes::CAPACITY;
        let reader = knix_pipes::has_end(table, file.resource, .PipeRead);
        return (if room { knix_ready_abi::WRITABLE } else { 0 }) | (if reader { 0 } else { knix_ready_abi::POLLERR });
    }
    if file.kind == .Input { return knix_ready_abi::READABLE | knix_ready_abi::POLLHUP; }
    if file.kind == .Stream { return knix_ready_abi::WRITABLE; }
    if file.kind == .Character && file.resource == knix_devices::RANDOM { return knix_ready_abi::READABLE; }
    return knix_ready_abi::READABLE | knix_ready_abi::WRITABLE;
}

fn fd_generations(table: const knix_resources::DescriptorTable&, pipes: const knix_pipes::Pipes&,
                  terminals: const knix_terminals::Terminals&,
                  sockets: const knix_unix_sockets::UnixSockets&, rt: const PipeRuntime&,
                  desc_idx: i64, proc_idx: i64 = 0) -> u64, u64 {
    let file = table.descriptions[desc_idx];
    if file.kind == .UnixSocket { return knix_unix_sockets::socket_generations(sockets, file.resource); }
    if file.kind == .TerminalMaster {
        return terminals.entries[file.resource].output.writes, terminals.entries[file.resource].input.space_reopened;
    }
    if file.kind == .TerminalSlave {
        return terminals.entries[file.resource].input_ready, terminals.entries[file.resource].output.space_reopened;
    }
    if file.kind == .EventPoll { return rt.polls.notifications[desc_idx], 0; }
    if file.kind == .SignalFd {
        let arrivals = if proc_idx >= 0 && proc_idx < knix_execution::PROCESS_LIMIT { rt.sigfds[proc_idx].arrivals } else { 0 };
        return arrivals, 0;
    }
    if file.kind == .PidFd {
        let gen: u64 = if file.pid_state == .Reaped { 2 } else if file.pid_state == .Exited { 1 } else { 0 };
        return gen, 0;
    }
    if file.kind == .TimerFd { return file.timer_notifications, 0; }
    if file.kind == .EventCounter { return file.event_counter.writes, file.event_counter.reads; }
    if file.kind == .PipeRead { return pipes.buffers[file.resource].writes, 0; }
    if file.kind == .PipeWrite { return 0, pipes.buffers[file.resource].space_reopened; }
    return 0, 0;
}

fn signal_visible(table: const knix_resources::DescriptorTable&, watch: knix_event_polls::Registration,
                  pending_signals: u64) -> bool {
    return watch.signal_group == 0 || (table.descriptions[watch.target].signal_mask & pending_signals) != 0;
}

fn pending_event_poll(table: const knix_resources::DescriptorTable&, polls: const knix_event_polls::EventPolls&,
                      owner: i64, pending_signals: u64) -> bool {
    var owners = knix_resources::DescriptorBits {};
    knix_resources::bits_set(owners, owner);
    while knix_resources::bits_any(owners) {
        var nested = knix_resources::DescriptorBits {};
        for watch in polls.registrations {
            if watch.order == 0 || !knix_resources::bits_has(owners, watch.owner) { continue; }
            if watch.nested { knix_resources::bits_set(nested, watch.target); }
            else if signal_visible(table, watch, pending_signals) { return true; }
        }
        owners = nested;
    }
    return false;
}

fn discard_unready(polls: knix_event_polls::EventPolls&, owners: knix_resources::DescriptorBits) {
    var pending = owners;
    while knix_resources::bits_any(pending) {
        var nested = knix_resources::DescriptorBits {};
        for watch, index in polls.registrations {
            if watch.order == 0 || !knix_resources::bits_has(pending, watch.owner) { continue; }
            if watch.nested { knix_resources::bits_set(nested, watch.target); }
            polls.registrations[index].order = 0;
        }
        pending = nested;
    }
}

fn refresh_polls(rt: PipeRuntime&, table: const knix_resources::DescriptorTable&,
                 pipes: const knix_pipes::Pipes&, terminals: const knix_terminals::Terminals&,
                 sockets: const knix_unix_sockets::UnixSockets&) {
    if rt.polls.registrations.len == 0 { return; }
    knix_event_polls::purge(rt.polls, table);
    var nested = false;
    for watch, index in rt.polls.registrations {
        if watch.nested { nested = true; continue; }
        if !watch.enabled { continue; }
        if watch.signal_group != 0 {
            let p_idx = (watch.signal_group - 1) as i64;
            if p_idx >= 0 && p_idx < knix_execution::PROCESS_LIMIT &&
               rt.sigfds[p_idx].arrivals != watch.seen_reads {
                rt.polls.registrations[index].seen_reads = rt.sigfds[p_idx].arrivals;
                knix_event_polls::notify(rt.polls, index, knix_ready_abi::READABLE);
            }
            continue;
        }
        let ev = fd_events(table, pipes, terminals, sockets, rt, watch.target, 0);
        let r_gen, w_gen = fd_generations(table, pipes, terminals, sockets, rt, watch.target, 0);
        if table.descriptions[watch.target].kind == .EventCounter {
            let wake = (if r_gen != watch.seen_reads { knix_ready_abi::POLLIN } else { 0 }) |
                       (if w_gen != watch.seen_writes { knix_ready_abi::POLLOUT } else { 0 });
            knix_event_polls::refresh(rt.polls, index, ev, 0, 0, r_gen, w_gen, wake);
        } else {
            knix_event_polls::refresh(rt.polls, index, ev, knix_ready_abi::READABLE, knix_ready_abi::WRITABLE, r_gen, w_gen);
        }
    }
    if !nested { return; }
    for _ in knix_event_polls::MAX_LINKS {
        for watch, index in rt.polls.registrations {
            if !watch.nested { continue; }
            let ev = if knix_event_polls::pending(rt.polls, watch.target) { knix_ready_abi::READABLE } else { 0 };
            let r_gen, w_gen = fd_generations(table, pipes, terminals, sockets, rt, watch.target);
            knix_event_polls::refresh(rt.polls, index, ev, knix_ready_abi::READABLE, knix_ready_abi::WRITABLE, r_gen, w_gen);
        }
    }
}

fn epoll_create(table: knix_resources::DescriptorTable&, call: u64, arg: u64) -> i64 {
    let flags = arg & 0xffffffff;
    if call == knix_abi::SYS_EPOLL_CREATE {
        if (flags as! i32) <= 0 { return knix_abi::ERR_INVAL; }
    } else if (flags & ~knix_io::O_CLOEXEC) != 0 { return knix_abi::ERR_INVAL; }
    let cloexec = call == knix_abi::SYS_EPOLL_CREATE1 && flags != 0;
    return knix_io::fd_result(knix_resources::open_resource(table, .EventPoll, 0, cloexec, 2));
}

fn epoll_ctl(pid: i32, proc_idx: i64, memory: const knix_execution::GuestMemory&, table: const knix_resources::DescriptorTable&,
             pipes: const knix_pipes::Pipes&, terminals: const knix_terminals::Terminals&,
             sockets: const knix_unix_sockets::UnixSockets&,
             rt: PipeRuntime&, epfd: u64, op: u64, fd: u64, ev_addr: u64, machine: u16) -> i64 {
    knix_event_polls::purge(rt.polls, table);
    let owner = knix_resources::slot(table, knix_resources::GuestFd { (epfd & 0xffffffff) as i64 });
    let descriptor = (fd & 0xffffffff) as i64;
    let target = knix_resources::slot(table, knix_resources::GuestFd { descriptor });
    if owner < 0 || target < 0 { return knix_abi::ERR_BADF; }
    if owner == target || table.descriptions[owner].kind != .EventPoll { return knix_abi::ERR_INVAL; }
    let kind = table.descriptions[target].kind;
    if kind == .File || kind == .Directory || kind == .HostRoFile || kind == .HostRoDir ||
       kind == .DeviceDirectory || (kind == .Character && table.descriptions[target].resource != knix_devices::RANDOM) {
        return knix_abi::ERR_PERM;
    }
    let idx = knix_event_polls::find(rt.polls, owner, descriptor, target);
    if op == knix_ready_abi::EPOLL_CTL_DEL {
        if idx < 0 { return knix_abi::ERR_NOENT; }
        knix_event_polls::remove(rt.polls, idx);
        return 0;
    }
    if op != knix_ready_abi::EPOLL_CTL_ADD && op != knix_ready_abi::EPOLL_CTL_MOD { return knix_abi::ERR_INVAL; }
    let width, data_off = epoll_layout(machine);
    if knix_execution::accessible(memory, knix_execution::GuestAddress { ev_addr }, knix_execution::CAN_READ) < (width as u64) {
        return knix_abi::ERR_FAULT;
    }
    var raw: u8[16] = [0; 16];
    if knix_memory::read(pid, ev_addr, raw[..width]) != width { return knix_abi::ERR_FAULT; }
    let interest = knix_elf::le32(raw[..width], 0);
    if (interest & knix_ready_abi::EPOLL_EXCLUSIVE) != 0 { return knix_abi::ERR_INVAL; }
    let nested = kind == .EventPoll;
    var watch = knix_event_polls::Registration {
        owner: owner, owner_identity: table.descriptions[owner].identity,
        descriptor: descriptor, target: target, target_identity: table.descriptions[target].identity,
        nested: nested,
        interest: interest | knix_ready_abi::POLLERR | knix_ready_abi::POLLHUP,
        edge: (interest & knix_ready_abi::EPOLL_EDGE) != 0,
        oneshot: (interest & knix_ready_abi::EPOLL_ONESHOT) != 0,
        data: knix_elf::le64(raw[..width], data_off),
    };
    if kind == .SignalFd {
        watch.signal_group = (proc_idx + 1) as i32;
        watch.seen_reads = rt.sigfds[proc_idx].arrivals;
        if idx >= 0 {
            let old = rt.polls.registrations[idx];
            watch.signal_group = old.signal_group;
            watch.seen_reads = old.seen_reads;
            watch.current = old.current & watch.interest;
            if watch.current != 0 { watch.order = old.order; }
            else { watch.order = 0; }
        }
    }
    var installed = idx;
    if op == knix_ready_abi::EPOLL_CTL_ADD {
        if idx >= 0 { return knix_abi::ERR_EXIST; }
        if rt.polls.registrations.len == knix_event_polls::WATCH_LIMIT { return knix_abi::ERR_NOSPC; }
        if nested && !knix_event_polls::permits_nesting(rt.polls, owner, target) { return knix_abi::ERR_LOOP; }
        installed = rt.polls.registrations.len;
        rt.polls.registrations.push(watch);
    } else {
        if idx < 0 { return knix_abi::ERR_NOENT; }
        rt.polls.registrations[idx] = watch;
    }
    if kind == .SignalFd && signal_visible(table, watch, sigfd_pending_mask(rt, proc_idx)) {
        knix_event_polls::notify(rt.polls, installed, knix_ready_abi::READABLE);
    }
    refresh_polls(rt, table, pipes, terminals, sockets);
    return 0;
}

fn sample_ready(req: const ReadyWait&, table: const knix_resources::DescriptorTable&,
                pipes: const knix_pipes::Pipes&, terminals: const knix_terminals::Terminals&,
                sockets: const knix_unix_sockets::UnixSockets&,
                rt: const PipeRuntime&, report: ReadyReport&) {
    let select = req.kind == .Select;
    let words = knix_resources::FD_WORDS;
    for i in req.count {
        var fd = i;
        var requested: u32 = 0;
        let w = i >> 6;
        let bit = (1 as u64) << (i & 63);
        if select {
            let desired = req.sets[w] | req.sets[words + w] | req.sets[2 * words + w];
            if (desired & bit) == 0 { continue; }
        } else {
            fd = req.watchers[i].descriptor;
            requested = req.watchers[i].events;
            if fd < 0 { continue; }
        }
        let desc = knix_resources::slot(table, knix_resources::GuestFd { fd });
        let ev = if desc < 0 { knix_ready_abi::POLLNVAL } else { fd_events(table, pipes, terminals, sockets, rt, desc, req.proc_idx) };
        if !select {
            let matching = ev & (requested | knix_ready_abi::REPORT_ALWAYS);
            report.events[i] = matching as u16;
            if matching != 0 { report.count += 1; }
        } else {
            if desc < 0 { report.count = knix_abi::ERR_BADF; return; }
            let masks: u32[3] = [knix_ready_abi::SELECT_READ, knix_ready_abi::SELECT_WRITE, knix_ready_abi::SELECT_EXCEPT];
            for d in 3 {
                let idx = d * words + w;
                if (req.sets[idx] & bit) != 0 && (ev & masks[d]) != 0 {
                    report.sets[idx] |= bit;
                    report.count += 1;
                }
            }
        }
    }
}

fn decode_timeout_ptr(pid: i32, memory: const knix_execution::GuestMemory&, ptr: u64,
                      microseconds: bool, now: i64, out_deadline: i64&) -> i64 {
    if ptr == 0 { return 0; }
    if knix_execution::accessible(memory, knix_execution::GuestAddress { ptr }, knix_execution::CAN_READ) < 16 {
        return knix_abi::ERR_FAULT;
    }
    var raw: u8[16] = [0; 16];
    if knix_memory::read(pid, ptr, raw[..]) != 16 { return knix_abi::ERR_FAULT; }
    let ns = knix_linux_clock::decode_duration(raw[..], microseconds);
    if ns < 0 { return knix_abi::ERR_INVAL; }
    let ms = knix_linux_clock::ceil_milliseconds(ns);
    out_deadline = now + min(ms, MAX_TIME - now);
    return 0;
}

fn apply_temp_mask(pid: i32, memory: const knix_execution::GuestMemory&, mask_ptr: u64,
                   sigsetsize: u64, req: ReadyWait&) -> i64 {
    if mask_ptr == 0 { return 0; }
    if sigsetsize != 8 { return knix_abi::ERR_INVAL; }
    if knix_execution::accessible(memory, knix_execution::GuestAddress { mask_ptr }, knix_execution::CAN_READ) < 8 {
        return knix_abi::ERR_FAULT;
    }
    var raw: u8[8] = [0; 8];
    if knix_memory::read(pid, mask_ptr, raw[..]) != 8 { return knix_abi::ERR_FAULT; }
    var prev: u64 = 0;
    if knix_ptrace::get_mask(pid, prev) < 0 { return knix_abi::ERR_IO; }
    let next = knix_execution::signal_mask_after(0, knix_elf::le64(raw[..], 0), knix_execution::SET_MASK);
    if knix_ptrace::set_mask(pid, next) < 0 { return knix_abi::ERR_IO; }
    req.use_mask = true;
    req.previous_mask = prev;
    return 0;
}

fn restore_temp_mask(pid: i32, req: ReadyWait&) {
    if req.use_mask {
        knix_ptrace::set_mask(pid, req.previous_mask);
        req.use_mask = false;
    }
}

fn deliver_ready(pid: i32, memory: const knix_execution::GuestMemory&, table: const knix_resources::DescriptorTable&,
                 pipes: const knix_pipes::Pipes&, terminals: const knix_terminals::Terminals&,
                 sockets: const knix_unix_sockets::UnixSockets&,
                 rt: PipeRuntime&, req: const ReadyWait&, machine: u16) -> i64 {
    if req.kind == .Poll {
        var report = ReadyReport {};
        sample_ready(req, table, pipes, terminals, sockets, rt, report);
        for i in req.count {
            var rev: u8[2] = [0; 2];
            knix_stat::put_field(rev[..], 0, report.events[i], 2);
            let addr = req.poll_address + ((i * knix_ready_abi::POLLFD_BYTES + 6) as u64);
            if knix_memory::write(pid, addr, rev[..]) != 2 { return knix_abi::ERR_FAULT; }
        }
        return report.count;
    }
    if req.kind == .Select {
        var report = ReadyReport {};
        sample_ready(req, table, pipes, terminals, sockets, rt, report);
        if report.count < 0 { return report.count; }
        let words = (req.count + 63) / 64;
        for d in 3 {
            let addr = req.set_addresses[d];
            if addr == 0 || req.set_bytes == 0 { continue; }
            var out: u8[knix_resources::FD_WORDS * 8] = [0; knix_resources::FD_WORDS * 8];
            for w in words {
                knix_stat::put_field(out[..], w * 8, report.sets[d * knix_resources::FD_WORDS + w], 8);
            }
            if knix_memory::write(pid, addr, out[..req.set_bytes]) != req.set_bytes { return knix_abi::ERR_FAULT; }
        }
        return report.count;
    }
    // EventPoll delivery (respects x86-64 12B vs AArch64 16B struct epoll_event ABI).
    let width, data_off = epoll_layout(machine);
    let pending_sigs = sigfd_pending_mask(rt, req.proc_idx);
    let through = rt.polls.sequence;
    var count: i64 = 0;
    while count < req.count {
        let idx = knix_event_polls::next(rt.polls, req.event_poll, through);
        if idx < 0 { break; }
        let watch = rt.polls.registrations[idx];
        let ready = if watch.nested { pending_event_poll(table, rt.polls, watch.target, pending_sigs) }
                    else { signal_visible(table, watch, pending_sigs) };
        if !ready {
            if watch.nested {
                var bits = knix_resources::DescriptorBits {};
                knix_resources::bits_set(bits, watch.target);
                discard_unready(rt.polls, bits);
            }
            rt.polls.registrations[idx].order = 0;
            continue;
        }
        var raw: u8[16] = [0; 16];
        knix_stat::put_field(raw[..width], 0, watch.current, 4);
        knix_stat::put_field(raw[..width], data_off, watch.data, 8);
        let dst = req.poll_address + ((count * width) as u64);
        if knix_memory::write(pid, dst, raw[..width]) != width {
            return if count == 0 { knix_abi::ERR_FAULT } else { count };
        }
        knix_event_polls::delivered(rt.polls, idx);
        count += 1;
    }
    return count;
}

fn ready_now(req: const ReadyWait&, table: const knix_resources::DescriptorTable&,
             pipes: const knix_pipes::Pipes&, terminals: const knix_terminals::Terminals&,
             sockets: const knix_unix_sockets::UnixSockets&, rt: const PipeRuntime&) -> bool {
    if req.kind == .EventPoll {
        return pending_event_poll(table, rt.polls, req.event_poll, sigfd_pending_mask(rt, req.proc_idx));
    }
    var report = ReadyReport {};
    sample_ready(req, table, pipes, terminals, sockets, rt, report);
    return report.count != 0;
}

fn submit_readiness(pid: i32, proc_idx: i64, thread_slot: i64, memory: const knix_execution::GuestMemory&,
                    table: knix_resources::DescriptorTable&, pipes: const knix_pipes::Pipes&,
                    terminals: const knix_terminals::Terminals&,
                    sockets: const knix_unix_sockets::UnixSockets&, rt: PipeRuntime&,
                    call: u64, frame: const u64[:], now: i64, machine: u16) -> i64, i64 {
    refresh_timers(table, rt, now);
    refresh_polls(rt, table, pipes, terminals, sockets);
    var req = ReadyWait { proc_idx: proc_idx, thread_slot: thread_slot };
    if call == knix_abi::SYS_NANOSLEEP || call == knix_abi::SYS_CLOCK_NANOSLEEP {
        let is_clock = call == knix_abi::SYS_CLOCK_NANOSLEEP;
        let clock_id = if is_clock { frame[1] & 0xffffffff } else { 1 };
        let flags = if is_clock { frame[2] & 0xffffffff } else { 0 };
        let req_addr = if is_clock { frame[3] } else { frame[1] };
        let rem_addr = if is_clock { frame[4] } else { frame[2] };
        if (clock_id != 0 && clock_id != 1 && clock_id != 7) || (flags & ~1) != 0 {
            return knix_abi::ERR_INVAL, -1;
        }
        if req_addr == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { req_addr }, knix_execution::CAN_READ) < 16 {
            return knix_abi::ERR_FAULT, -1;
        }
        var raw: u8[16] = [0; 16];
        if knix_memory::read(pid, req_addr, raw[..]) != 16 { return knix_abi::ERR_FAULT, -1; }
        let ns = knix_linux_clock::decode_duration(raw[..], false);
        if ns < 0 { return knix_abi::ERR_INVAL, -1; }
        let ms = knix_linux_clock::ceil_milliseconds(ns);
        var wake_at: i64 = now;
        if flags == 1 {
            let cur_ms = if clock_id == 0 { time_ns() / knix_linux_clock::NANOS_PER_MILLISECOND } else { now };
            if ms > cur_ms { wake_at = now + min(ms - cur_ms, MAX_TIME - now); }
        } else {
            wake_at = now + min(ms, MAX_TIME - now);
        }
        if wake_at <= now { return 0, -1; }
        let wslot = alloc_ready_wait(rt, thread_slot);
        if wslot < 0 { return knix_abi::ERR_AGAIN, -1; }
        req.kind = .Poll;
        req.count = 0;
        req.deadline = wake_at;
        req.rem_addr = if flags == 0 { rem_addr } else { 0 };
        req.is_relative_sleep = flags == 0;
        rt.ready_waits[wslot] = req;
        rt.active_ready += 1;
        return 0, wslot;
    }
    if call == knix_abi::SYS_POLL || call == knix_abi::SYS_PPOLL {
        let count = frame[2] & 0xffffffff;
        if count > (table.allocation_limit as u64) { return knix_abi::ERR_INVAL, -1; }
        req.kind = .Poll;
        req.count = count as i64;
        req.poll_address = frame[1];
        if req.count > 0 {
            let bytes = req.count * knix_ready_abi::POLLFD_BYTES;
            if knix_execution::accessible(memory, knix_execution::GuestAddress { req.poll_address }, knix_execution::CAN_WRITE) < (bytes as u64) {
                return knix_abi::ERR_FAULT, -1;
            }
            var raw: u8[knix_resources::FD_LIMIT * 8] = [0; knix_resources::FD_LIMIT * 8];
            if knix_memory::read(pid, req.poll_address, raw[..bytes]) != bytes { return knix_abi::ERR_FAULT, -1; }
            for i in req.count {
                let at = i * 8;
                req.watchers[i] = ReadyWatch { knix_elf::le32(raw[..bytes], at) as! i32, knix_elf::le16(raw[..bytes], at + 4) };
            }
        }
        if call == knix_abi::SYS_POLL {
            let tmo = (frame[3] & 0xffffffff) as! i32;
            if tmo >= 0 { req.deadline = now + min(tmo as i64, MAX_TIME - now); }
        } else {
            let trc = decode_timeout_ptr(pid, memory, frame[3], false, now, req.deadline);
            if trc < 0 { return trc, -1; }
            let mrc = apply_temp_mask(pid, memory, frame[4], frame[5], req);
            if mrc < 0 { return mrc, -1; }
        }
    } else if call == knix_abi::SYS_SELECT || call == knix_abi::SYS_PSELECT6 {
        let nfds = (frame[1] & 0xffffffff) as! i32;
        if nfds < 0 { return knix_abi::ERR_INVAL, -1; }
        req.kind = .Select;
        req.count = min(nfds as i64, table.allocation_limit);
        let words = (req.count + 63) / 64;
        req.set_bytes = words * 8;
        if req.set_bytes > 0 {
            for d in 3 {
                let ptr = frame[2 + d];
                req.set_addresses[d] = ptr;
                if ptr == 0 { continue; }
                if knix_execution::accessible(memory, knix_execution::GuestAddress { ptr }, knix_execution::CAN_WRITE) < (req.set_bytes as u64) {
                    return knix_abi::ERR_FAULT, -1;
                }
                var raw: u8[knix_resources::FD_WORDS * 8] = [0; knix_resources::FD_WORDS * 8];
                if knix_memory::read(pid, ptr, raw[..req.set_bytes]) != req.set_bytes { return knix_abi::ERR_FAULT, -1; }
                for w in words {
                    req.sets[d * knix_resources::FD_WORDS + w] = knix_elf::le64(raw[..req.set_bytes], w * 8);
                }
            }
        }
        let trc = decode_timeout_ptr(pid, memory, frame[5], call == knix_abi::SYS_SELECT, now, req.deadline);
        if trc < 0 { return trc, -1; }
        if call == knix_abi::SYS_PSELECT6 && frame[6] != 0 {
            if knix_execution::accessible(memory, knix_execution::GuestAddress { frame[6] }, knix_execution::CAN_READ) < 16 {
                return knix_abi::ERR_FAULT, -1;
            }
            var sigarg: u8[16] = [0; 16];
            if knix_memory::read(pid, frame[6], sigarg[..]) != 16 { return knix_abi::ERR_FAULT, -1; }
            let mrc = apply_temp_mask(pid, memory, knix_elf::le64(sigarg[..], 0), knix_elf::le64(sigarg[..], 8), req);
            if mrc < 0 { return mrc, -1; }
        }
    } else {
        let ep_slot = knix_resources::slot(table, knix_resources::GuestFd { (frame[1] & 0xffffffff) as i64 });
        if ep_slot < 0 { return knix_abi::ERR_BADF, -1; }
        if table.descriptions[ep_slot].kind != .EventPoll { return knix_abi::ERR_INVAL, -1; }
        let maxev = (frame[3] & 0xffffffff) as! i32;
        if maxev <= 0 || maxev > 65536 { return knix_abi::ERR_INVAL, -1; }
        let width, _ = epoll_layout(machine);
        if knix_execution::accessible(memory, knix_execution::GuestAddress { frame[2] }, knix_execution::CAN_WRITE) < ((maxev as u64) * (width as u64)) {
            return knix_abi::ERR_FAULT, -1;
        }
        req.kind = .EventPoll;
        req.event_poll = ep_slot;
        req.poll_address = frame[2];
        req.count = maxev;
        if call == knix_abi::SYS_EPOLL_PWAIT2 {
            let trc = decode_timeout_ptr(pid, memory, frame[4], false, now, req.deadline);
            if trc < 0 { return trc, -1; }
            let mrc = apply_temp_mask(pid, memory, frame[5], frame[6], req);
            if mrc < 0 { return mrc, -1; }
        } else {
            let tmo = (frame[4] & 0xffffffff) as! i32;
            if tmo >= 0 { req.deadline = now + min(tmo as i64, MAX_TIME - now); }
            if call == knix_abi::SYS_EPOLL_PWAIT {
                let mrc = apply_temp_mask(pid, memory, frame[5], frame[6], req);
                if mrc < 0 { return mrc, -1; }
            }
        }
    }

    if ready_now(req, table, pipes, terminals, sockets, rt) || (req.deadline >= 0 && now >= req.deadline) {
        let res = deliver_ready(pid, memory, table, pipes, terminals, sockets, rt, req, machine);
        restore_temp_mask(pid, req);
        return res, -1;
    }
    let wslot = alloc_ready_wait(rt, thread_slot);
    if wslot < 0 {
        restore_temp_mask(pid, req);
        return knix_abi::ERR_AGAIN, -1;
    }
    rt.ready_waits[wslot] = req;
    rt.active_ready += 1;
    return 0, wslot;
}

fn wake_waiters(proc_idx: i64, group_pid: i32, threads: knix_execution::ThreadGroup&,
                actions: const knix_execution::SignalActions&, memory: const knix_execution::GuestMemory&,
                table: knix_resources::DescriptorTable&, pipes: knix_pipes::Pipes&,
                terminals: knix_terminals::Terminals&,
                sockets: const knix_unix_sockets::UnixSockets&, rt: PipeRuntime&,
                pipe_slots: i64[knix_execution::THREAD_LIMIT]&, ready_slots: i64[knix_execution::THREAD_LIMIT]&,
                reply_restart: u64[knix_execution::THREAD_LIMIT]&, now: i64, machine: u16) -> i32 {
    refresh_timers(table, rt, now);
    if rt.polls.registrations.len > 0 { refresh_polls(rt, table, pipes, terminals, sockets); }
    if !has_waits(rt) { return 0; }
    var shared_t: i64 = -1;
    var shared_w: i64 = -1;
    var shared_is_pipe = false;
    var shared_sig: i64 = 0;

    for wslot in rt.waits.len {
        if rt.waits[wslot].active && rt.waits[wslot].proc_idx == proc_idx {
            let tslot = rt.waits[wslot].thread_slot;
            if threads.entries[tslot].id == 0 { continue; }
            let target = threads.entries[tslot].kernel_id;
            let res = try_pipe(target, group_pid, wslot, memory, table, pipes, terminals, rt, now, false);
            if res != WAIT {
                finish_pipe(rt, wslot, table);
                pipe_slots[tslot] = -1;
                threads.entries[tslot].reply = res;
                threads.entries[tslot].reply_pending = true;
                reply_restart[tslot] = 0;
                continue;
            }
            var pending: u64 = 0;
            let status = knix_linux_signal::pending(target, 0, pending);
            if status < 0 { return status; }
            let sig = knix_execution::interrupting_signal(actions, pending);
            if sig != 0 {
                let ires = try_pipe(target, group_pid, wslot, memory, table, pipes, terminals, rt, now, true);
                if ires != WAIT {
                    finish_pipe(rt, wslot, table);
                    pipe_slots[tslot] = -1;
                    threads.entries[tslot].reply = ires;
                    threads.entries[tslot].reply_pending = true;
                    reply_restart[tslot] = 0;
                } else {
                    interrupt_pipe(threads, actions, table, rt, wslot, tslot, pipe_slots, reply_restart, sig);
                }
            } else if shared_t < 0 {
                let sh = knix_linux_signal::pending(target, 1, pending);
                if sh < 0 { return sh; }
                let ssig = knix_execution::interrupting_signal(actions, pending);
                if ssig != 0 { shared_t = tslot; shared_w = wslot; shared_is_pipe = true; shared_sig = ssig; }
            }
        }
    }
    for wslot in rt.ready_waits.len {
        if rt.ready_waits[wslot].kind != .None && rt.ready_waits[wslot].proc_idx == proc_idx {
            let tslot = rt.ready_waits[wslot].thread_slot;
            if threads.entries[tslot].id == 0 { continue; }
            let target = threads.entries[tslot].kernel_id;
            let req = rt.ready_waits[wslot];
            if ready_now(req, table, pipes, terminals, sockets, rt) || (req.deadline >= 0 && now >= req.deadline) {
                let res = deliver_ready(target, memory, table, pipes, terminals, sockets, rt, req, machine);
                restore_temp_mask(target, rt.ready_waits[wslot]);
                rt.ready_waits[wslot] = ReadyWait {};
                rt.active_ready -= 1;
                ready_slots[tslot] = -1;
                threads.entries[tslot].reply = res;
                threads.entries[tslot].reply_pending = true;
                reply_restart[tslot] = 0;
                continue;
            }
            var pending: u64 = 0;
            let status = knix_linux_signal::pending(target, 0, pending);
            if status < 0 { return status; }
            let sig = knix_execution::interrupting_signal(actions, pending);
            if sig != 0 {
                // shortcut: restores previous_mask immediately on EINTR; signals blocked in previous_mask stay masked.
                write_sleep_rem(target, memory, rt.ready_waits[wslot], now);
                restore_temp_mask(target, rt.ready_waits[wslot]);
                rt.ready_waits[wslot] = ReadyWait {};
                rt.active_ready -= 1;
                ready_slots[tslot] = -1;
                threads.entries[tslot].reply = knix_abi::ERR_INTR;
                threads.entries[tslot].reply_pending = true;
                reply_restart[tslot] = 0;
            } else if shared_t < 0 {
                let sh = knix_linux_signal::pending(target, 1, pending);
                if sh < 0 { return sh; }
                let ssig = knix_execution::interrupting_signal(actions, pending);
                if ssig != 0 { shared_t = tslot; shared_w = wslot; shared_is_pipe = false; shared_sig = ssig; }
            }
        }
    }

    if shared_t >= 0 {
        if shared_is_pipe {
            interrupt_pipe(threads, actions, table, rt, shared_w, shared_t, pipe_slots, reply_restart, shared_sig);
        } else {
            write_sleep_rem(threads.entries[shared_t].kernel_id, memory, rt.ready_waits[shared_w], now);
            restore_temp_mask(threads.entries[shared_t].kernel_id, rt.ready_waits[shared_w]);
            rt.ready_waits[shared_w] = ReadyWait {};
            rt.active_ready -= 1;
            ready_slots[shared_t] = -1;
            threads.entries[shared_t].reply = knix_abi::ERR_INTR;
            threads.entries[shared_t].reply_pending = true;
            reply_restart[shared_t] = 0;
        }
    }
    return 0;
}

fn write_sleep_rem(target: i32, memory: const knix_execution::GuestMemory&, req: const ReadyWait&, now: i64) {
    if !req.is_relative_sleep || req.rem_addr == 0 { return; }
    if knix_execution::accessible(memory, knix_execution::GuestAddress { req.rem_addr }, knix_execution::CAN_WRITE) < 16 {
        return;
    }
    let rem_ms = if req.deadline > now { req.deadline - now } else { 0 };
    var raw: u8[16] = [0; 16];
    knix_linux_clock::encode_time(raw[..], rem_ms * knix_linux_clock::NANOS_PER_MILLISECOND, false);
    knix_memory::write(target, req.rem_addr, raw[..]);
}

fn interrupt_pipe(threads: knix_execution::ThreadGroup&, actions: const knix_execution::SignalActions&,
                  table: knix_resources::DescriptorTable&, rt: PipeRuntime&, wslot: i64, tslot: i64,
                  pipe_slots: i64[knix_execution::THREAD_LIMIT]&,
                  reply_restart: u64[knix_execution::THREAD_LIMIT]&, sig: i64) {
    let completed = rt.waits[wslot].completed;
    let op = rt.waits[wslot].operation;
    finish_pipe(rt, wslot, table);
    pipe_slots[tslot] = -1;
    if completed > 0 {
        threads.entries[tslot].reply = completed;
        reply_restart[tslot] = 0;
    } else if (actions.flags[sig] & knix_execution::RESTART) != 0 {
        threads.entries[tslot].reply = knix_abi::RESTART_SYSCALL;
        reply_restart[tslot] = op;
    } else {
        threads.entries[tslot].reply = knix_abi::ERR_INTR;
        reply_restart[tslot] = 0;
    }
    threads.entries[tslot].reply_pending = true;
}

fn cancel_waits(rt: PipeRuntime&, table: knix_resources::DescriptorTable&, pipe_wslot: i64, ready_wslot: i64) {
    if pipe_wslot >= 0 && pipe_wslot < rt.waits.len && rt.waits[pipe_wslot].active { finish_pipe(rt, pipe_wslot, table); }
    if ready_wslot >= 0 && ready_wslot < rt.ready_waits.len && rt.ready_waits[ready_wslot].kind != .None {
        rt.ready_waits[ready_wslot] = ReadyWait {};
        rt.active_ready -= 1;
    }
}
