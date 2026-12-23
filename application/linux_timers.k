import os;
import std;
import application.guest_memory;
import domain.execution.address_space;
import domain.execution.clock_wait;
import domain.execution.page_arena;
import domain.execution.signal_mask;
import domain.execution.thread_group;
import domain.execution.timers;
import platform.linux_ptrace;
import platform.linux_signal;
import shim.elf64;
import shim.linux_clock;
import shim.linux_stat;
import shim.linux_timers;
import shim.linux_x86_64.signal_frame;
import shim.linux_x86_64.syscall;

namespace knix_linux_timers;
namespace linux_time = knix_linux_clock;
namespace abi = knix_timer_abi;

let WAIT: i64 = -4096;
let FAULT_SIGNALS: u64 = (1 << 3) | (1 << 4) | (1 << 6) | (1 << 7) | (1 << 10) | (1 << 30);

struct Interval {
    interval: i64 = 0,
    value: i64 = 0,
}

struct ThreadPending {
    proc_idx: i64 = 0,
    tid: i32 = 0,
    item: knix_execution::PendingSignal = knix_execution::PendingSignal {},
}

struct SuspendState {
    active: bool = false,
    in_handler: bool = false,
    restore_depth: i32 = 0,
    saved_mask: u64 = 0,
    temp_mask: u64 = 0,
}

struct ProcTimers {
    timers: knix_timers::Timers = knix_timers::Timers {},
    proc_pending: knix_execution::SignalState = knix_execution::SignalState {},
    sig_waits: knix_execution::SignalWait[knix_execution::THREAD_LIMIT] = [knix_execution::SignalWait {}; knix_execution::THREAD_LIMIT],
    suspend: SuspendState[knix_execution::THREAD_LIMIT] = [SuspendState {}; knix_execution::THREAD_LIMIT],
    inject: knix_execution::PendingSignal[knix_execution::THREAD_LIMIT] = [knix_execution::PendingSignal {}; knix_execution::THREAD_LIMIT],
}

root struct TimerSignalRuntime {
    entries: ProcTimers[>..] = [],
    thread_pending: ThreadPending[>..] = [],
}

fn ensure(rt: TimerSignalRuntime&, idx: i64) {
    while rt.entries.len <= idx {
        rt.entries.push(ProcTimers {});
    }
}

fn clear_proc_thread_pending(rt: TimerSignalRuntime&, idx: i64) {
    var i: i64 = rt.thread_pending.len;
    while i > 0 {
        i -= 1;
        if rt.thread_pending[i].proc_idx == idx { remove_thread_pending(rt, i); }
    }
}

fn reset_process(rt: TimerSignalRuntime&, idx: i64) {
    ensure(rt, idx);
    rt.entries[idx] = ProcTimers {};
    clear_proc_thread_pending(rt, idx);
}

fn on_exec(rt: TimerSignalRuntime&, idx: i64) {
    ensure(rt, idx);
    let pt: ProcTimers& = rt.entries[idx];
    let saved_real = pt.timers.real;
    let saved_waiting = pt.timers.real_waiting;
    pt.timers = knix_timers::Timers { real: saved_real, real_waiting: saved_waiting };
    knix_execution::clear_timer_pending(pt.proc_pending);
    clear_proc_thread_pending(rt, idx);
    for s in knix_execution::THREAD_LIMIT {
        pt.sig_waits[s] = knix_execution::SignalWait {};
        pt.suspend[s] = SuspendState {};
        pt.inject[s] = knix_execution::PendingSignal {};
    }
}

fn clear_thread(rt: TimerSignalRuntime&, idx: i64, slot: i64, tid: i32) {
    if idx < 0 || idx >= rt.entries.len { return; }
    let pt: ProcTimers& = rt.entries[idx];
    pt.sig_waits[slot] = knix_execution::SignalWait {};
    pt.suspend[slot] = SuspendState {};
    pt.inject[slot] = knix_execution::PendingSignal {};
    var i: i64 = rt.thread_pending.len;
    while i > 0 {
        i -= 1;
        if rt.thread_pending[i].proc_idx == idx && rt.thread_pending[i].tid == tid { remove_thread_pending(rt, i); }
    }
}

fn is_thread_waiting(rt: const TimerSignalRuntime&, proc_idx: i64, slot: i64) -> bool {
    if proc_idx < 0 || proc_idx >= rt.entries.len { return false; }
    return rt.entries[proc_idx].sig_waits[slot].active || rt.entries[proc_idx].suspend[slot].active;
}

fn guest_clock(id: u64) -> knix_execution::GuestClock, bool {
    if id == linux_time::REALTIME { return .Realtime, true; }
    if id == linux_time::MONOTONIC { return .Monotonic, true; }
    if id == linux_time::BOOTTIME { return .Boottime, true; }
    return .Monotonic, false;
}

fn clock_now(clock: knix_execution::GuestClock) -> i64 {
    return if clock == .Realtime { time_ns() } else { clock_ns() };
}

fn window(memory: const knix_execution::GuestMemory&, addr: u64, size: u64, access: u32) -> bool {
    return addr != 0 && knix_execution::accessible(memory, knix_execution::GuestAddress { addr }, access) >= size;
}

fn read_interval(pid: i32, memory: const knix_execution::GuestMemory&, addr: u64, microseconds: bool) -> Interval, i64 {
    if !window(memory, addr, abi::TIMER_BYTES as u64, knix_execution::CAN_READ) { return Interval {}, knix_abi::ERR_FAULT; }
    var bytes: u8[abi::TIMER_BYTES] = [0; abi::TIMER_BYTES];
    if knix_memory::read(pid, addr, bytes[..]) != abi::TIMER_BYTES { return Interval {}, knix_abi::ERR_FAULT; }
    let period = linux_time::decode_duration(bytes[..linux_time::TIME_BYTES], microseconds);
    let value = linux_time::decode_duration(bytes[linux_time::TIME_BYTES..], microseconds);
    if period < 0 || value < 0 { return Interval {}, knix_abi::ERR_INVAL; }
    return Interval { period, value }, 0;
}

fn write_interval(pid: i32, memory: const knix_execution::GuestMemory&, addr: u64, interval: Interval, microseconds: bool) -> i64 {
    if !window(memory, addr, abi::TIMER_BYTES as u64, knix_execution::CAN_WRITE) { return knix_abi::ERR_FAULT; }
    var bytes: u8[abi::TIMER_BYTES] = [0; abi::TIMER_BYTES];
    linux_time::encode_time(bytes[..linux_time::TIME_BYTES], interval.interval, microseconds);
    linux_time::encode_time(bytes[linux_time::TIME_BYTES..], interval.value, microseconds);
    return if knix_memory::write(pid, addr, bytes[..]) == abi::TIMER_BYTES { 0 } else { knix_abi::ERR_FAULT };
}

fn current_interval(schedule: const knix_timers::Schedule&) -> Interval {
    return Interval { schedule.interval, knix_timers::remaining(schedule, clock_now(schedule.clock)) };
}

fn accepts_timer(operation: u64) -> bool {
    return (operation >= knix_abi::SYS_TIMER_CREATE && operation <= knix_abi::SYS_TIMER_DELETE) ||
           operation == knix_abi::SYS_ALARM || operation == knix_abi::SYS_GETITIMER || operation == knix_abi::SYS_SETITIMER;
}

fn remove_thread_pending(rt: TimerSignalRuntime&, index: i64) {
    let last = rt.thread_pending.len - 1;
    for i in last - index { rt.thread_pending[index + i] = rt.thread_pending[index + i + 1]; }
    rt.thread_pending.pop();
}

fn clear_thread_timer(rt: TimerSignalRuntime&, proc_idx: i64, timer_id: i32 = -1) {
    var i: i64 = rt.thread_pending.len;
    while i > 0 {
        i -= 1;
        let tp = rt.thread_pending[i];
        if tp.proc_idx == proc_idx && tp.item.posix_timer && (timer_id < 0 || tp.item.sender == timer_id) {
            remove_thread_pending(rt, i);
        }
    }
}

fn extend_thread_timer(rt: TimerSignalRuntime&, proc_idx: i64, tid: i32, timer_id: i32, expirations: i64) -> bool {
    for i in rt.thread_pending.len {
        let entry = rt.thread_pending[i];
        if entry.proc_idx == proc_idx && entry.tid == tid && entry.item.posix_timer && entry.item.sender == timer_id {
            rt.thread_pending[i].item.status = knix_timers::add_overruns(entry.item.status, expirations);
            return true;
        }
    }
    return false;
}

fn clear_signal(rt: TimerSignalRuntime&, proc_idx: i64, number: i32) {
    if proc_idx < 0 || proc_idx >= rt.entries.len { return; }
    knix_execution::clear_pending(rt.entries[proc_idx].proc_pending, number);
    var i: i64 = rt.thread_pending.len;
    while i > 0 {
        i -= 1;
        if rt.thread_pending[i].proc_idx == proc_idx && rt.thread_pending[i].item.number == number {
            remove_thread_pending(rt, i);
        }
    }
}

fn enqueue_thread(rt: TimerSignalRuntime&, proc_idx: i64, tid: i32, actions: const knix_execution::SignalActions&,
                  item: knix_execution::PendingSignal, blocked: bool) -> bool {
    if !blocked && knix_execution::discard_signal(actions, item.number) { return true; }
    if item.posix_timer {
        var count: i64 = 0;
        for entry in rt.thread_pending { if entry.proc_idx == proc_idx && entry.tid == tid { count += 1; } }
        if count >= knix_execution::PENDING_LIMIT + knix_timers::LIMIT { return false; }
    } else if item.number < knix_execution::REALTIME_FIRST {
        for entry in rt.thread_pending {
            if entry.proc_idx == proc_idx && entry.tid == tid && entry.item.number == item.number { return true; }
        }
    } else {
        let rt_limit = knix_execution::PENDING_LIMIT - knix_execution::REALTIME_FIRST + 1;
        var ordinary: i64 = 0;
        for entry in rt.thread_pending {
            if entry.proc_idx == proc_idx && entry.tid == tid && !entry.item.posix_timer { ordinary += 1; }
        }
        if ordinary >= rt_limit { return false; }
    }
    rt.thread_pending.push(ThreadPending { proc_idx, tid, item });
    return true;
}

fn enqueue_proc(rt: TimerSignalRuntime&, proc_idx: i64, actions: const knix_execution::SignalActions&,
                item: knix_execution::PendingSignal, blocked_by_all: bool) -> bool {
    ensure(rt, proc_idx);
    return knix_execution::enqueue_signal(rt.entries[proc_idx].proc_pending, actions, item, blocked_by_all);
}

fn thread_pending_mask(rt: const TimerSignalRuntime&, proc_idx: i64, tid: i32) -> u64 {
    var mask: u64 = 0;
    for entry in rt.thread_pending {
        if entry.proc_idx == proc_idx && entry.tid == tid { mask |= knix_execution::signal_bit(entry.item.number); }
    }
    return mask;
}

fn pending_mask_for(rt: const TimerSignalRuntime&, proc_idx: i64, tid: i32) -> u64 {
    if proc_idx < 0 || proc_idx >= rt.entries.len { return 0; }
    return knix_execution::pending_mask(rt.entries[proc_idx].proc_pending) | thread_pending_mask(rt, proc_idx, tid);
}

fn take_thread_pending(rt: TimerSignalRuntime&, proc_idx: i64, tid: i32, actions: const knix_execution::SignalActions&,
                       blocked: u64, synchronous: bool) -> knix_execution::PendingSignal {
    var slot: i64 = -1;
    var number: i32 = 65;
    var excluded = blocked;
    if synchronous && (thread_pending_mask(rt, proc_idx, tid) & ~blocked & FAULT_SIGNALS) != 0 {
        excluded |= ~FAULT_SIGNALS;
    }
    var i: i64 = 0;
    while i < rt.thread_pending.len {
        if rt.thread_pending[i].proc_idx != proc_idx || rt.thread_pending[i].tid != tid { i += 1; continue; }
        let current = rt.thread_pending[i].item.number;
        if (knix_execution::signal_bit(current) & excluded) == 0 {
            if !synchronous && knix_execution::discard_signal(actions, current) {
                remove_thread_pending(rt, i);
                continue;
            }
            if current < number {
                slot = i;
                number = current;
            }
        }
        i += 1;
    }
    if slot < 0 { return knix_execution::PendingSignal {}; }
    let item = rt.thread_pending[slot].item;
    remove_thread_pending(rt, slot);
    return item;
}

fn consumed(signal: knix_execution::PendingSignal, timers: knix_timers::Timers&) {
    if signal.posix_timer {
        let slot = knix_timers::timer_slot(timers, signal.sender);
        if slot >= 0 { timers.entries[slot].overrun = signal.status; }
    }
    if signal.number == (knix_execution::SIG_ALARM as i32) && signal.process_directed && timers.real_waiting {
        timers.real_waiting = false;
        knix_timers::expire(timers.real, clock_now(.Monotonic));
    }
}

fn take_matching(rt: TimerSignalRuntime&, proc_idx: i64, tid: i32, actions: const knix_execution::SignalActions&,
                 mask: u64) -> knix_execution::PendingSignal {
    var signal = take_thread_pending(rt, proc_idx, tid, actions, ~mask, true);
    if signal.number == 0 {
        signal = knix_execution::take_pending(rt.entries[proc_idx].proc_pending, actions, ~mask, true);
    }
    if signal.number != 0 { consumed(signal, rt.entries[proc_idx].timers); }
    return signal;
}

fn take_deliverable(rt: TimerSignalRuntime&, proc_idx: i64, tid: i32, actions: const knix_execution::SignalActions&,
                    blocked: u64) -> knix_execution::PendingSignal {
    var signal = take_thread_pending(rt, proc_idx, tid, actions, blocked, false);
    if signal.number == 0 {
        signal = knix_execution::take_pending(rt.entries[proc_idx].proc_pending, actions, blocked, false);
    }
    if signal.number != 0 { consumed(signal, rt.entries[proc_idx].timers); }
    return signal;
}

fn create_timer(pid: i32, pt: ProcTimers&, threads: const knix_execution::ThreadGroup&,
                memory: const knix_execution::GuestMemory&, clock: u64, address: u64, output: u64) -> i64 {
    var event = abi::Event { signal: knix_execution::SIG_ALARM as u32 };
    if address != 0 {
        if !window(memory, address, abi::EVENT_BYTES as u64, knix_execution::CAN_READ) { return knix_abi::ERR_FAULT; }
        var bytes: u8[abi::EVENT_BYTES] = [0; abi::EVENT_BYTES];
        if knix_memory::read(pid, address, bytes[..]) != abi::EVENT_BYTES { return knix_abi::ERR_FAULT; }
        event = abi::decode_event(bytes[..]);
    }
    let id = clock & 0xffffffff;
    let source, supported = guest_clock(id);
    if !supported {
        if id == 8 || id == 9 { return knix_abi::ERR_PERM; }
        return if id < 10 || id == 11 { knix_abi::ERR_OPNOTSUPP } else { knix_abi::ERR_INVAL };
    }
    if event.notify != abi::SIGEV_SIGNAL && event.notify != abi::SIGEV_NONE &&
       event.notify != abi::SIGEV_THREAD && event.notify != abi::SIGEV_THREAD_ID { return knix_abi::ERR_INVAL; }
    let directed = event.notify == abi::SIGEV_THREAD_ID;
    if event.notify != abi::SIGEV_NONE && (event.signal == 0 || event.signal > knix_execution::SIGNAL_COUNT) {
        return knix_abi::ERR_INVAL;
    }
    if directed && knix_execution::thread_slot(threads, event.thread) < 0 { return knix_abi::ERR_INVAL; }
    let slot = knix_timers::free_slot(pt.timers);
    if slot < 0 { return knix_abi::ERR_AGAIN; }
    if !window(memory, output, 4, knix_execution::CAN_WRITE) { return knix_abi::ERR_FAULT; }
    let timer_id = pt.timers.next_id;
    pt.timers.next_id += 1;
    let notify = knix_timers::Notification {
        number: if event.notify == abi::SIGEV_NONE { 0 } else { event.signal as i32 },
        tid: if directed { event.thread as i32 } else { 0 },
        value: if address != 0 { event.value } else { timer_id as u64 },
    };
    pt.timers.entries[slot] = knix_timers::Timer { id: timer_id as i32, clock: source, notify: notify };
    var raw: u8[4] = [0; 4];
    knix_stat::put_field(raw[..], 0, timer_id as u64, 4);
    return if knix_memory::write(pid, output, raw[..]) == 4 { 0 } else { knix_abi::ERR_FAULT };
}

fn dispatch_interval(pid: i32, pt: ProcTimers&, memory: const knix_execution::GuestMemory&,
                     operation: u64, a: u64, b: u64, c: u64) -> i64 {
    let previous = if pt.timers.real_waiting { Interval { interval: pt.timers.real.interval } }
                   else { current_interval(pt.timers.real) };
    if operation == knix_abi::SYS_ALARM {
        let now = clock_now(.Monotonic);
        let remaining = previous.value;
        let requested = (a & 0xffffffff) as i64 * linux_time::NANOS_PER_SECOND;
        knix_timers::set(pt.timers.real, .Monotonic, now, requested, 0, false);
        pt.timers.real_waiting = false;
        let second = linux_time::NANOS_PER_SECOND;
        let whole = remaining / second;
        return if (whole == 0 && remaining != 0) || remaining % second >= second / 2 { whole + 1 } else { whole };
    }
    if operation == knix_abi::SYS_GETITIMER {
        if (a & 0xffffffff) != 0 { return knix_abi::ERR_INVAL; }
        return write_interval(pid, memory, b, previous, true);
    }
    var requested = Interval {};
    if b != 0 {
        let spec, rc = read_interval(pid, memory, b, true);
        if rc < 0 { return rc; }
        requested = spec;
    }
    if (a & 0xffffffff) != 0 { return knix_abi::ERR_INVAL; }
    let period = if requested.value == 0 { 0 } else { requested.interval };
    knix_timers::set(pt.timers.real, .Monotonic, clock_now(.Monotonic), requested.value, period, false);
    pt.timers.real_waiting = false;
    return if c == 0 { 0 } else { write_interval(pid, memory, c, previous, true) };
}

fn dispatch_timer(pid: i32, rt: TimerSignalRuntime&, proc_idx: i64,
                  threads: const knix_execution::ThreadGroup&, memory: const knix_execution::GuestMemory&,
                  operation: u64, a: u64, b: u64, c: u64, d: u64) -> i64 {
    ensure(rt, proc_idx);
    let pt: ProcTimers& = rt.entries[proc_idx];
    if operation < knix_abi::SYS_TIMER_CREATE {
        return dispatch_interval(pid, pt, memory, operation, a, b, c);
    }
    if operation == knix_abi::SYS_TIMER_CREATE {
        return create_timer(pid, pt, threads, memory, a, b, c);
    }
    var spec = Interval {};
    if operation == knix_abi::SYS_TIMER_SETTIME {
        let requested, rc = read_interval(pid, memory, c, false);
        if rc < 0 { return rc; }
        spec = requested;
    }
    let id = (a & 0xffffffff) as! i32;
    let slot = knix_timers::timer_slot(pt.timers, id);
    if slot < 0 { return knix_abi::ERR_INVAL; }
    let timer: knix_timers::Timer& = pt.timers.entries[slot];
    if operation == knix_abi::SYS_TIMER_GETOVERRUN { return timer.overrun; }
    if operation == knix_abi::SYS_TIMER_GETTIME {
        return write_interval(pid, memory, b, current_interval(timer.schedule), false);
    }
    if operation == knix_abi::SYS_TIMER_DELETE {
        timer = knix_timers::Timer {};
        knix_execution::clear_timer_pending(rt.entries[proc_idx].proc_pending, id);
        clear_thread_timer(rt, proc_idx, id);
        return 0;
    }
    let previous = current_interval(timer.schedule);
    let absolute = (b & linux_time::TIMER_ABSTIME) != 0;
    let clock = if !absolute && timer.clock == .Realtime { knix_execution::GuestClock.Monotonic } else { timer.clock };
    let now = clock_now(clock);
    if now < 0 { return knix_abi::ERR_IO; }
    knix_timers::set(timer.schedule, clock, now, spec.value, spec.interval, absolute);
    timer.overrun = 0;
    knix_execution::clear_timer_pending(rt.entries[proc_idx].proc_pending, id);
    clear_thread_timer(rt, proc_idx, id);
    return if d == 0 { 0 } else { write_interval(pid, memory, d, previous, false) };
}

fn read_queued_info(pid: i32, memory: const knix_execution::GuestMemory&,
                    address: u64, number: u64, match_number: bool = false) -> knix_execution::PendingSignal, i64 {
    let prefix = knix_x64_signal_frame::INFO_PREFIX_SIZE;
    if !window(memory, address, prefix as u64, knix_execution::CAN_READ) {
        return knix_execution::PendingSignal {}, knix_abi::ERR_FAULT;
    }
    var bytes: u8[knix_x64_signal_frame::INFO_PREFIX_SIZE] = [0; knix_x64_signal_frame::INFO_PREFIX_SIZE];
    if knix_memory::read(pid, address, bytes[..]) != prefix {
        return knix_execution::PendingSignal {}, knix_abi::ERR_FAULT;
    }
    let signo: u64 = if match_number { knix_elf::le32(bytes[..], 0) } else { number };
    let info = knix_x64_signal_frame::read_info(bytes[..], signo);
    if !knix_x64_signal_frame::known_info(signo, info.code as! i32) {
        let size = knix_x64_signal_frame::INFO_SIZE;
        if !window(memory, address, size as u64, knix_execution::CAN_READ) { return info, knix_abi::ERR_FAULT; }
        let tail_len = size - prefix;
        var extra: u8[knix_x64_signal_frame::INFO_SIZE - knix_x64_signal_frame::INFO_PREFIX_SIZE] =
            [0; knix_x64_signal_frame::INFO_SIZE - knix_x64_signal_frame::INFO_PREFIX_SIZE];
        if knix_memory::read(pid, address + (prefix as u64), extra[..]) != tail_len { return info, knix_abi::ERR_FAULT; }
        for byte in extra { if byte != 0 { return info, knix_abi::ERR_2BIG; } }
    }
    return info, if signo == number { 0 } else { knix_abi::ERR_INVAL };
}

fn write_siginfo(pid: i32, memory: const knix_execution::GuestMemory&, addr: u64,
                 signal: knix_execution::PendingSignal) -> i64 {
    let size = knix_x64_signal_frame::INFO_SIZE;
    if !window(memory, addr, size as u64, knix_execution::CAN_WRITE) { return knix_abi::ERR_FAULT; }
    var bytes: u8[knix_x64_signal_frame::INFO_SIZE] = [0; knix_x64_signal_frame::INFO_SIZE];
    knix_x64_signal_frame::write_info(bytes[..], signal);
    return if knix_memory::write(pid, addr, bytes[..]) == size { 0 } else { knix_abi::ERR_FAULT };
}

fn finish_sigtimedwait(pid: i32, memory: const knix_execution::GuestMemory&, rt: TimerSignalRuntime&,
                       proc_idx: i64, tid: i32, actions: const knix_execution::SignalActions&,
                       wait: knix_execution::SignalWait) -> i64 {
    let signal = take_matching(rt, proc_idx, tid, actions, wait.mask);
    if signal.number == 0 {
        if wait.deadline_ns >= 0 && clock_now(.Monotonic) >= wait.deadline_ns { return knix_abi::ERR_AGAIN; }
        return WAIT;
    }
    if wait.info != 0 {
        let wrc = write_siginfo(pid, memory, wait.info, signal);
        if wrc < 0 { return wrc; }
    }
    return signal.number;
}

fn start_sigtimedwait(pid: i32, rt: TimerSignalRuntime&, proc_idx: i64, slot: i64, tid: i32,
                      memory: const knix_execution::GuestMemory&, actions: const knix_execution::SignalActions&,
                      set_addr: u64, info_addr: u64, tmo_addr: u64, sigsetsize: u64) -> i64, bool {
    if sigsetsize != 8 { return knix_abi::ERR_INVAL, false; }
    if !window(memory, set_addr, 8, knix_execution::CAN_READ) { return knix_abi::ERR_FAULT, false; }
    var raw_set: u8[8] = [0; 8];
    if knix_memory::read(pid, set_addr, raw_set[..]) != 8 { return knix_abi::ERR_FAULT, false; }
    let mask = knix_execution::signal_mask_after(0, knix_elf::le64(raw_set[..], 0), knix_execution::SET_MASK);
    var deadline: i64 = -1;
    if tmo_addr != 0 {
        if !window(memory, tmo_addr, linux_time::TIME_BYTES as u64, knix_execution::CAN_READ) {
            return knix_abi::ERR_FAULT, false;
        }
        var raw_tmo: u8[linux_time::TIME_BYTES] = [0; linux_time::TIME_BYTES];
        if knix_memory::read(pid, tmo_addr, raw_tmo[..]) != linux_time::TIME_BYTES {
            return knix_abi::ERR_FAULT, false;
        }
        let dur = linux_time::decode_duration(raw_tmo[..], false);
        if dur < 0 { return knix_abi::ERR_INVAL, false; }
        let now = clock_now(.Monotonic);
        deadline = if dur == 0 { 0 } else if dur > knix_timers::MAX_INTERVAL - now { knix_timers::MAX_INTERVAL } else { now + dur };
    }
    ensure(rt, proc_idx);
    let w = knix_execution::SignalWait { true, mask, info_addr, deadline };
    let res = finish_sigtimedwait(pid, memory, rt, proc_idx, tid, actions, w);
    if res != WAIT { return res, false; }
    rt.entries[proc_idx].sig_waits[slot] = w;
    return 0, true;
}

fn start_pause(pid: i32, rt: TimerSignalRuntime&, proc_idx: i64, slot: i64) -> i64, bool {
    var saved: u64 = 0;
    if knix_ptrace::get_mask(pid, saved) < 0 { return knix_abi::ERR_IO, false; }
    ensure(rt, proc_idx);
    rt.entries[proc_idx].suspend[slot] = SuspendState { active: true, saved_mask: saved, temp_mask: saved };
    return 0, true;
}

fn start_sigsuspend(pid: i32, rt: TimerSignalRuntime&, proc_idx: i64, slot: i64,
                    memory: const knix_execution::GuestMemory&, mask_addr: u64, sigsetsize: u64) -> i64, bool {
    if sigsetsize != 8 { return knix_abi::ERR_INVAL, false; }
    if !window(memory, mask_addr, 8, knix_execution::CAN_READ) { return knix_abi::ERR_FAULT, false; }
    var raw_mask: u8[8] = [0; 8];
    if knix_memory::read(pid, mask_addr, raw_mask[..]) != 8 { return knix_abi::ERR_FAULT, false; }
    var saved: u64 = 0;
    if knix_ptrace::get_mask(pid, saved) < 0 { return knix_abi::ERR_IO, false; }
    let temp = knix_execution::signal_mask_after(saved, knix_elf::le64(raw_mask[..], 0), knix_execution::SET_MASK);
    if knix_ptrace::set_mask(pid, temp) < 0 { return knix_abi::ERR_IO, false; }
    ensure(rt, proc_idx);
    rt.entries[proc_idx].suspend[slot] = SuspendState { active: true, saved_mask: saved, temp_mask: temp };
    return 0, true;
}

fn on_signal_stop(target: i32, rt: TimerSignalRuntime&, proc_idx: i64, slot: i64, sig_num: i32) {
    if proc_idx < 0 || proc_idx >= rt.entries.len { return; }
    let pt: ProcTimers& = rt.entries[proc_idx];
    if pt.inject[slot].number == sig_num {
        var bytes: u8[knix_x64_signal_frame::INFO_SIZE] = [0; knix_x64_signal_frame::INFO_SIZE];
        knix_x64_signal_frame::write_info(bytes[..], pt.inject[slot]);
        knix_linux_signal::set_info(target, bytes[..]);
        pt.inject[slot] = knix_execution::PendingSignal {};
    }
    if pt.suspend[slot].restore_depth > 0 {
        if pt.suspend[slot].in_handler {
            pt.suspend[slot].restore_depth += 1;
        } else {
            pt.suspend[slot].in_handler = true;
        }
    }
}

fn on_sigreturn(target: i32, rt: TimerSignalRuntime&, proc_idx: i64, slot: i64) {
    if proc_idx < 0 || proc_idx >= rt.entries.len { return; }
    let st: SuspendState& = rt.entries[proc_idx].suspend[slot];
    if st.restore_depth > 0 {
        st.restore_depth -= 1;
        if st.restore_depth == 0 {
            knix_ptrace::set_mask(target, st.saved_mask);
            st.in_handler = false;
        }
    }
}

fn process_has_armed_timers(rt: const TimerSignalRuntime&, proc_idx: i64) -> bool {
    if proc_idx < 0 || proc_idx >= rt.entries.len { return false; }
    let pt: const ProcTimers& = rt.entries[proc_idx];
    if pt.timers.real.deadline >= 0 { return true; }
    for t in pt.timers.entries {
        if t.notify.number != 0 && t.schedule.deadline >= 0 { return true; }
    }
    for s in knix_execution::THREAD_LIMIT {
        if pt.sig_waits[s].active && pt.sig_waits[s].deadline_ns >= 0 { return true; }
    }
    return false;
}

fn next_wakeup_ns(rt: const TimerSignalRuntime&, proc_idx: i64, mono_now: i64, real_now: i64) -> i64 {
    if proc_idx < 0 || proc_idx >= rt.entries.len { return -1; }
    let pt: const ProcTimers& = rt.entries[proc_idx];
    var best: i64 = -1;
    let consider = fn[best: i64&](delta: i64) {
        let d = if delta < 1 { 1 } else { delta };
        if best < 0 || d < best { best = d; }
    };
    if !pt.timers.real_waiting && pt.timers.real.deadline >= 0 {
        consider(pt.timers.real.deadline - mono_now);
    }
    for t in pt.timers.entries {
        if t.notify.number != 0 && t.schedule.deadline >= 0 {
            let now = if t.schedule.clock == .Realtime { real_now } else { mono_now };
            consider(t.schedule.deadline - now);
        }
    }
    for s in knix_execution::THREAD_LIMIT {
        if pt.sig_waits[s].active && pt.sig_waits[s].deadline_ns >= 0 {
            consider(pt.sig_waits[s].deadline_ns - mono_now);
        }
    }
    return best;
}

// Expire due timers for one process and return true if a timer fired SIGKILL.
fn expire_process_timers(rt: TimerSignalRuntime&, proc_idx: i64,
                         threads: const knix_execution::ThreadGroup&,
                         actions: const knix_execution::SignalActions&) -> bool {
    if proc_idx < 0 || proc_idx >= rt.entries.len { return false; }
    let mono_now = clock_now(.Monotonic);
    let real_now = clock_now(.Realtime);
    if !rt.entries[proc_idx].timers.real_waiting && rt.entries[proc_idx].timers.real.deadline >= 0 {
        let periods = knix_timers::expire(rt.entries[proc_idx].timers.real, mono_now);
        if periods > 0 {
            rt.entries[proc_idx].timers.real_waiting = rt.entries[proc_idx].timers.real.interval != 0;
            let item = knix_execution::PendingSignal {
                number: knix_execution::SIG_ALARM as i32,
                code: 128,
                process_directed: true,
            };
            enqueue_proc(rt, proc_idx, actions, item, true);
        }
    }
    var killed = false;
    for index in knix_timers::LIMIT {
        if rt.entries[proc_idx].timers.entries[index].notify.number == 0 ||
           rt.entries[proc_idx].timers.entries[index].schedule.deadline < 0 { continue; }
        let clock = rt.entries[proc_idx].timers.entries[index].schedule.clock;
        let now = if clock == .Realtime { real_now } else { mono_now };
        let periods = knix_timers::expire(rt.entries[proc_idx].timers.entries[index].schedule, now);
        if periods == 0 { continue; }
        let notify = rt.entries[proc_idx].timers.entries[index].notify;
        let timer_id = rt.entries[proc_idx].timers.entries[index].id;
        if notify.number == (knix_execution::SIG_KILL as i32) {
            killed = true;
            continue;
        }
        let directed = notify.tid != 0;
        if directed {
            if knix_execution::thread_slot(threads, notify.tid as u64) < 0 { continue; }
            if extend_thread_timer(rt, proc_idx, notify.tid, timer_id, periods) { continue; }
            let info = knix_execution::PendingSignal {
                number: notify.number, code: knix_execution::SI_TIMER, sender: timer_id,
                status: knix_timers::add_overruns(0, periods - 1), value: notify.value,
                posix_timer: true, process_directed: false,
            };
            enqueue_thread(rt, proc_idx, notify.tid, actions, info, true);
        } else {
            if knix_execution::extend_timer_pending(rt.entries[proc_idx].proc_pending, timer_id, periods) { continue; }
            let info = knix_execution::PendingSignal {
                number: notify.number, code: knix_execution::SI_TIMER, sender: timer_id,
                status: knix_timers::add_overruns(0, periods - 1), value: notify.value,
                posix_timer: true, process_directed: true,
            };
            enqueue_proc(rt, proc_idx, actions, info, true);
        }
    }
    return killed;
}

fn take_for_sigfd(rt: TimerSignalRuntime&, proc_idx: i64, actions: const knix_execution::SignalActions&,
                  mask: u64, out: knix_execution::PendingSignal&) -> bool {
    if proc_idx < 0 || proc_idx >= rt.entries.len || mask == 0 { return false; }
    var i: i64 = 0;
    while i < rt.thread_pending.len {
        let tp = rt.thread_pending[i];
        if tp.proc_idx == proc_idx && tp.item.number > 0 &&
           (tp.item.number as u64) <= knix_execution::SIGNAL_COUNT &&
           (knix_execution::signal_bit(tp.item.number) & mask) != 0 {
            out = tp.item;
            remove_thread_pending(rt, i);
            consumed(out, rt.entries[proc_idx].timers);
            return true;
        }
        i += 1;
    }
    let taken = knix_execution::take_pending(rt.entries[proc_idx].proc_pending, actions, ~mask, true);
    if taken.number == 0 { return false; }
    out = taken;
    consumed(out, rt.entries[proc_idx].timers);
    return true;
}

// Wake rt_sigtimedwait waiters, flush unblocked signals to kernel via tgkill + inject[], and wake rt_sigsuspend waiters.
fn wake_and_deliver(rt: TimerSignalRuntime&, proc_idx: i64, host_pid: i32,
                    threads: knix_execution::ThreadGroup&, actions: const knix_execution::SignalActions&,
                    memory: const knix_execution::GuestMemory&,
                    reply_restart: u64[knix_execution::THREAD_LIMIT]&) {
    if proc_idx < 0 || proc_idx >= rt.entries.len { return; }

    // Pass 1: try consuming matching signals or expiring timeouts for rt_sigtimedwait waiters.
    for s in knix_execution::THREAD_LIMIT {
        if !rt.entries[proc_idx].sig_waits[s].active || threads.entries[s].id == 0 { continue; }
        let ktid = threads.entries[s].kernel_id;
        let tid = threads.entries[s].id;
        let w = rt.entries[proc_idx].sig_waits[s];
        let res = finish_sigtimedwait(ktid, memory, rt, proc_idx, tid, actions, w);
        if res != WAIT {
            rt.entries[proc_idx].sig_waits[s] = knix_execution::SignalWait {};
            threads.entries[s].reply = res;
            threads.entries[s].reply_pending = true;
            reply_restart[s] = 0;
        }
    }

    // Pass 2: flush unblocked pending signals into host_tid via tgkill + inject[slot].
    for s in knix_execution::THREAD_LIMIT {
        let t = threads.entries[s];
        if t.id == 0 || t.kernel_id <= 0 || rt.entries[proc_idx].inject[s].number != 0 { continue; }
        var blocked: u64 = 0;
        if knix_ptrace::get_mask(t.kernel_id, blocked) < 0 { continue; }
        var excluded = blocked;
        if rt.entries[proc_idx].sig_waits[s].active { excluded |= rt.entries[proc_idx].sig_waits[s].mask; }
        let item = take_deliverable(rt, proc_idx, t.id, actions, excluded);
        if item.number != 0 {
            rt.entries[proc_idx].inject[s] = item;
            knix_linux_signal::send(host_pid, t.kernel_id, item.number);
        }
    }

    // Pass 3: interrupt rt_sigtimedwait on unblocked caught signals outside wait.mask, and wake rt_sigsuspend waiters.
    for s in knix_execution::THREAD_LIMIT {
        let t = threads.entries[s];
        if t.id == 0 || t.kernel_id <= 0 { continue; }
        if rt.entries[proc_idx].sig_waits[s].active {
            var kpend: u64 = 0;
            var kshared: u64 = 0;
            knix_linux_signal::pending(t.kernel_id, 0, kpend);
            knix_linux_signal::pending(t.kernel_id, 1, kshared);
            let combined = (kpend | kshared) & ~rt.entries[proc_idx].sig_waits[s].mask;
            if knix_execution::interrupting_signal(actions, combined) != 0 {
                rt.entries[proc_idx].sig_waits[s] = knix_execution::SignalWait {};
                threads.entries[s].reply = knix_abi::ERR_INTR;
                threads.entries[s].reply_pending = true;
                reply_restart[s] = 0;
            }
        }
        if rt.entries[proc_idx].suspend[s].active {
            var kpend: u64 = 0;
            var kshared: u64 = 0;
            knix_linux_signal::pending(t.kernel_id, 0, kpend);
            knix_linux_signal::pending(t.kernel_id, 1, kshared);
            let combined = kpend | kshared;
            if knix_execution::interrupting_signal(actions, combined) != 0 {
                rt.entries[proc_idx].suspend[s].active = false;
                rt.entries[proc_idx].suspend[s].in_handler = false;
                rt.entries[proc_idx].suspend[s].restore_depth = 1;
                threads.entries[s].reply = knix_abi::ERR_INTR;
                threads.entries[s].reply_pending = true;
                reply_restart[s] = 0;
            }
        }
    }
}
