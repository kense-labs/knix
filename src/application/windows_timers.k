import application.thread_calls;
import application.windows_code;
import application.windows_time;
import domain.execution.address_space;
import domain.execution.clock_wait;
import domain.execution.page_arena;
import domain.execution.signal_mask;
import domain.execution.thread_group;
import domain.execution.timers;
import platform.windows_api;
import shim.linux_clock;
import shim.linux_timers;
import shim.linux_x86_64.syscall;
import shim.x86_64.code_map;

namespace knix_windows_timers;
namespace linux_time = knix_linux_clock;
namespace abi = knix_timer_abi;

struct Interval {
    interval: i64 = 0,
    value: i64 = 0,
}

struct Expiration {
    signal: knix_execution::PendingSignal = knix_execution::PendingSignal {},
    tid: i32 = 0,
    periods: i64 = 1,
}

fn accepts(operation: u64) -> bool {
    return (operation >= knix_abi::SYS_TIMER_CREATE && operation <= knix_abi::SYS_TIMER_DELETE) ||
           operation == knix_abi::SYS_ALARM || operation == knix_abi::SYS_GETITIMER || operation == knix_abi::SYS_SETITIMER;
}

fn readable(memory: const knix_execution::GuestMemory&, address: u64, size: i64) -> bool {
    return knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_READ) >= (size as u64);
}

fn read_interval(memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
                 address: u64, microseconds: bool) -> Interval, i64 {
    if !readable(memory, address, abi::TIMER_BYTES) { return Interval {}, knix_abi::ERR_FAULT; }
    var bytes: u8[abi::TIMER_BYTES] = [0; abi::TIMER_BYTES];
    knix_windows_code::read(code, address, bytes[..]);
    let period = linux_time::decode_duration(bytes[..linux_time::TIME_BYTES], microseconds);
    let value = linux_time::decode_duration(bytes[linux_time::TIME_BYTES..], microseconds);
    if period < 0 || value < 0 { return Interval {}, knix_abi::ERR_INVAL; }
    return Interval { period, value }, 0;
}

fn write_interval(memory: const knix_execution::GuestMemory&, address: u64, interval: Interval, microseconds: bool) -> i64 {
    if !knix_threads::writable(memory, address, abi::TIMER_BYTES as u64) { return knix_abi::ERR_FAULT; }
    var bytes: u8[abi::TIMER_BYTES] = [0; abi::TIMER_BYTES];
    linux_time::encode_time(bytes[..linux_time::TIME_BYTES], interval.interval, microseconds);
    linux_time::encode_time(bytes[linux_time::TIME_BYTES..], interval.value, microseconds);
    knix_win::copy_native_bytes(address, bytes[0], abi::TIMER_BYTES as u64);
    return 0;
}

fn current(schedule: const knix_timers::Schedule&) -> Interval {
    return Interval { schedule.interval, knix_timers::remaining(schedule, knix_windows_time::now(schedule.clock)) };
}

fn create(timers: knix_timers::Timers&, threads: const knix_execution::ThreadGroup&,
          memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
          clock: u64, address: u64, output: u64) -> i64 {
    var event = abi::Event { signal: knix_execution::SIG_ALARM as u32 };
    if address != 0 {
        if !readable(memory, address, abi::EVENT_BYTES) { return knix_abi::ERR_FAULT; }
        var bytes: u8[abi::EVENT_BYTES] = [0; abi::EVENT_BYTES];
        knix_windows_code::read(code, address, bytes[..]);
        event = abi::decode_event(bytes[..]);
    }
    let id = clock & 0xffffffff;
    let source, supported = knix_windows_time::guest_clock(id);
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
    let slot = knix_timers::free_slot(timers);
    if slot < 0 { return knix_abi::ERR_AGAIN; }
    if !knix_threads::writable(memory, output, 4) { return knix_abi::ERR_FAULT; }
    let timer_id = timers.next_id;
    timers.next_id += 1;
    let notify = knix_timers::Notification {
        number: if event.notify == abi::SIGEV_NONE { 0 } else { event.signal as i32 },
        tid: if directed { event.thread as i32 } else { 0 },
        value: if address != 0 { event.value } else { timer_id as u64 },
    };
    timers.entries[slot] = knix_timers::Timer { id: timer_id as i32, clock: source, notify: notify };
    let word = timer_id as u64;
    knix_win::copy_native_words(output, word, 4);
    return 0;
}

fn interval_timer(timers: knix_timers::Timers&, memory: const knix_execution::GuestMemory&,
                  code: const knix_x64_code::CodeMap&, operation: u64, a: u64, b: u64, c: u64) -> i64 {
    // Linux reports the real timer as expired while its periodic SIGALRM awaits delivery.
    let previous = if timers.real_waiting { Interval { interval: timers.real.interval } } else { current(timers.real) };
    if operation == knix_abi::SYS_ALARM {
        let now = knix_windows_time::now(.Monotonic);
        let remaining = previous.value;
        let requested = (a & 0xffffffff) as i64 * linux_time::NANOS_PER_SECOND;
        knix_timers::set(timers.real, .Monotonic, now, requested, 0, false);
        timers.real_waiting = false;
        let second = linux_time::NANOS_PER_SECOND;
        let whole = remaining / second;
        return if (whole == 0 && remaining != 0) || remaining % second >= second / 2 { whole + 1 } else { whole };
    }
    if operation == knix_abi::SYS_GETITIMER {
        if (a & 0xffffffff) != 0 { return knix_abi::ERR_INVAL; }
        return write_interval(memory, b, previous, true);
    }
    var requested = Interval {};
    if b != 0 {
        let spec, result = read_interval(memory, code, b, true);
        if result < 0 { return result; }
        requested = spec;
    }
    if (a & 0xffffffff) != 0 { return knix_abi::ERR_INVAL; }
    let period = if requested.value == 0 { 0 } else { requested.interval };
    knix_timers::set(timers.real, .Monotonic, knix_windows_time::now(.Monotonic), requested.value, period, false);
    timers.real_waiting = false;
    return if c == 0 { 0 } else { write_interval(memory, c, previous, true) };
}

fn dispatch(timers: knix_timers::Timers&, threads: const knix_execution::ThreadGroup&,
            memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&,
            operation: u64, a: u64, b: u64, c: u64, d: u64) -> i64, i32 {
    if operation < knix_abi::SYS_TIMER_CREATE { return interval_timer(timers, memory, code, operation, a, b, c), -1; }
    if operation == knix_abi::SYS_TIMER_CREATE { return create(timers, threads, memory, code, a, b, c), -1; }
    var spec = Interval {};
    if operation == knix_abi::SYS_TIMER_SETTIME {
        let requested, result = read_interval(memory, code, c, false);
        if result < 0 { return result, -1; }
        spec = requested;
    }
    let id = (a & 0xffffffff) as! i32;
    let slot = knix_timers::timer_slot(timers, id);
    if slot < 0 { return knix_abi::ERR_INVAL, -1; }
    let timer: knix_timers::Timer& = timers.entries[slot];
    if operation == knix_abi::SYS_TIMER_GETOVERRUN { return timer.overrun, -1; }
    if operation == knix_abi::SYS_TIMER_GETTIME { return write_interval(memory, b, current(timer.schedule), false), -1; }
    if operation == knix_abi::SYS_TIMER_DELETE {
        timer = knix_timers::Timer {};
        return 0, id;
    }
    let previous = current(timer.schedule);
    let absolute = (b & linux_time::TIMER_ABSTIME) != 0;
    let clock = if !absolute && timer.clock == .Realtime { knix_execution::GuestClock.Monotonic } else { timer.clock };
    let now = knix_windows_time::now(clock);
    if now < 0 { return knix_abi::ERR_IO, -1; }
    knix_timers::set(timer.schedule, clock, now, spec.value, spec.interval, absolute);
    timer.overrun = 0;
    return if d == 0 { 0 } else { write_interval(memory, d, previous, false) }, id;
}

fn asynchronous(timers: const knix_timers::Timers&) -> bool {
    if timers.real.deadline >= 0 { return true; }
    for timer in timers.entries {
        if timer.notify.number != 0 && timer.schedule.deadline >= 0 { return true; }
    }
    return false;
}

fn due(schedule: knix_timers::Schedule&, now_ms: i64, wake: i64&, rearm_on_delivery: bool = false) -> i64 {
    if schedule.deadline < 0 { return 0; }
    let now = knix_windows_time::now(schedule.clock);
    if now < 0 {
        knix_windows_time::wake_at(schedule.clock, linux_time::NANOS_PER_MILLISECOND, now_ms, wake);
        return 0;
    }
    let periods = knix_timers::expire(schedule, now);
    if schedule.deadline >= 0 && (!rearm_on_delivery || periods == 0) {
        knix_windows_time::wake_at(schedule.clock, schedule.deadline - now, now_ms, wake);
    }
    return periods;
}

fn expire(timers: knix_timers::Timers&, now_ms: i64, wake: i64&, events: Expiration[..knix_timers::LIMIT + 1]&) {
    if !timers.real_waiting && due(timers.real, now_ms, wake, true) > 0 {
        timers.real_waiting = timers.real.interval != 0;
        events.push(Expiration { signal: knix_execution::PendingSignal { number: knix_execution::SIG_ALARM as i32, code: 128 } });
    }
    for index in knix_timers::LIMIT {
        let timer: knix_timers::Timer& = timers.entries[index];
        if timer.notify.number == 0 { continue; }
        let periods = due(timer.schedule, now_ms, wake);
        if periods == 0 { continue; }
        let info = knix_execution::PendingSignal {
            number: timer.notify.number, code: knix_execution::SI_TIMER, sender: timer.id,
            status: knix_timers::add_overruns(0, periods - 1), value: timer.notify.value, posix_timer: true,
        };
        events.push(Expiration { info, timer.notify.tid, periods });
    }
}
