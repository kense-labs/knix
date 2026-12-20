import application.file_calls;
import application.windows_code;
import application.windows_io;
import application.windows_time;
import application.windows_timers;
import domain.execution.address_space;
import domain.execution.clock_wait;
import domain.execution.page_arena;
import domain.execution.timer_descriptors;
import domain.execution.timers;
import domain.resources.descriptor_table;
import platform.windows_api;
import shim.elf64;
import shim.linux_clock;
import shim.linux_stat;
import shim.linux_x86_64.syscall;
import shim.linux_x86_64.workspace;
import shim.x86_64.code_map;

namespace knix_windows_timer_fds;

let CANCEL_ON_SET: u64 = 2;
let SET_TICKS: u64 = 0x40085400;
let COUNTER_BYTES: i64 = 8;

struct Timers {
    entries: knix_timer_descriptors::Timer[knix_resources::FD_LIMIT] =
        [knix_timer_descriptors::Timer {}; knix_resources::FD_LIMIT],
}

fn publish(file: knix_resources::OpenFileDescription&, timer: const knix_timer_descriptors::Timer&) {
    file.timer_ready = timer.ticks != 0;
    file.timer_notifications = timer.notifications;
}

fn create(table: knix_resources::DescriptorTable&, timers: Timers&, id: u64, flags: u64) -> i64 {
    if (flags & ~(knix_io::O_NONBLOCK | knix_io::O_CLOEXEC)) != 0 { return knix_abi::ERR_INVAL; }
    if id == 8 || id == 9 { return knix_abi::ERR_PERM; }
    let clock, supported = knix_windows_time::guest_clock(id);
    if !supported { return knix_abi::ERR_INVAL; }
    let fd = knix_resources::open_resource(table, .TimerFd, 0,
                                           (flags & knix_io::O_CLOEXEC) != 0, 2 | (flags & knix_io::O_NONBLOCK));
    if fd < 0 { return knix_io::fd_result(fd); }
    timers.entries[table.entries[fd]] = knix_timer_descriptors::Timer { clock };
    return fd;
}

fn description(table: const knix_resources::DescriptorTable&, operation: u64, fd: u64) -> i64 {
    if operation != knix_abi::SYS_READ && operation != knix_abi::SYS_READV && operation != knix_abi::SYS_IOCTL { return -1; }
    let index = knix_resources::slot(table, knix_resources::GuestFd { (fd & 0xffffffff) as i64 });
    return if index >= 0 && table.descriptions[index].kind == .TimerFd { index } else { -1 };
}

fn control(table: knix_resources::DescriptorTable&, timers: Timers&, memory: const knix_execution::GuestMemory&,
           code: const knix_x64_code::CodeMap&, operation: u64, fd: u64, arg1: u64, arg2: u64,
           previous: u64, wake: i64&) -> i64 {
    let setting = operation == knix_abi::SYS_TIMERFD_SETTIME;
    let flags = arg1 & 0xffffffff;
    var interval = knix_windows_timers::Interval {};
    if setting {
        let input, status = knix_windows_timers::read_interval(memory, code, arg2, false);
        if status < 0 { return status; }
        if (flags & ~(knix_linux_clock::TIMER_ABSTIME | CANCEL_ON_SET)) != 0 { return knix_abi::ERR_INVAL; }
        interval = input;
    }
    let index = knix_resources::slot(table, knix_resources::GuestFd { (fd & 0xffffffff) as i64 });
    if index < 0 || (table.descriptions[index].status_flags & knix_workspace_abi::O_PATH) != 0 { return knix_abi::ERR_BADF; }
    if table.descriptions[index].kind != .TimerFd { return knix_abi::ERR_INVAL; }
    let file: knix_resources::OpenFileDescription& = table.descriptions[index];
    let timer: knix_timer_descriptors::Timer& = timers.entries[index];
    let old_clock = knix_windows_time::now(timer.schedule.clock);
    if old_clock < 0 { return knix_abi::ERR_IO; }
    if !setting {
        if knix_timer_descriptors::expire(timer, old_clock) { wake = 0; }
        if knix_timer_descriptors::rearm(timer, old_clock) { wake = 0; }
        publish(file, timer);
        return knix_windows_timers::write_interval(memory, arg1, current(timer, old_clock), false);
    }
    let absolute = (flags & knix_linux_clock::TIMER_ABSTIME) != 0;
    let cancel = timer.clock == .Realtime && absolute && (flags & CANCEL_ON_SET) != 0;
    var stamp = knix_timer_descriptors::ClockStamp {};
    if cancel {
        let observed, valid = clock_stamp();
        if !valid { return knix_abi::ERR_IO; }
        stamp = observed;
        knix_timer_descriptors::check_clock(timer, stamp);
    }
    let clock = if timer.clock == .Realtime && !absolute { knix_execution::GuestClock.Monotonic } else { timer.clock };
    let now = if clock == timer.schedule.clock { old_clock } else { knix_windows_time::now(clock) };
    if now < 0 { return knix_abi::ERR_IO; }
    let old = current(timer, old_clock);
    let canceled = knix_timer_descriptors::configure(timer, clock, now, interval.value, interval.interval, absolute, cancel, stamp);
    publish(file, timer);
    wake = 0;
    if canceled { return knix_abi::ERR_CANCELED; }
    return if previous == 0 { 0 } else { knix_windows_timers::write_interval(memory, previous, old, false) };
}

fn current(timer: const knix_timer_descriptors::Timer&, now: i64) -> knix_windows_timers::Interval {
    return knix_windows_timers::Interval { timer.schedule.interval, knix_timers::remaining(timer.schedule, now) };
}

fn clock_stamp() -> knix_timer_descriptors::ClockStamp, bool {
    // SystemTimeOfDayInformation exposes the adjusted boot timestamp and suspension bias.
    var info: u64[6] = [0; 6];
    var length: u32 = 0;
    let status = knix_win::query_system_information(3, info[..], 48, length);
    return knix_timer_descriptors::ClockStamp { info[0], info[5] }, status == 0 && length == 48 && info[0] != 0;
}

fn service(table: knix_resources::DescriptorTable&, timers: Timers&, now_ms: i64, wake: i64&) -> bool {
    var changed = false;
    var sampled = false;
    var valid_stamp = false;
    var stamp = knix_timer_descriptors::ClockStamp {};
    for index in knix_resources::FD_LIMIT {
        let file: knix_resources::OpenFileDescription& = table.descriptions[index];
        if file.kind != .TimerFd { continue; }
        let timer: knix_timer_descriptors::Timer& = timers.entries[index];
        if timer.cancel_on_set {
            if !sampled {
                let current, valid = clock_stamp();
                stamp = current;
                valid_stamp = valid;
                sampled = true;
            }
            if valid_stamp && knix_timer_descriptors::check_clock(timer, stamp) {
                publish(file, timer);
                changed = true;
            }
            let recheck = now_ms + knix_windows_time::ADJUSTABLE_CLOCK_RECHECK_MS;
            if recheck < wake { wake = recheck; }
        }
        if timer.expired || timer.schedule.deadline < 0 { continue; }
        let now = knix_windows_time::now(timer.schedule.clock);
        if now < 0 { knix_windows_time::wake_at(.Monotonic, knix_linux_clock::NANOS_PER_MILLISECOND, now_ms, wake); }
        else if knix_timer_descriptors::expire(timer, now) {
            publish(file, timer);
            changed = true;
        }
        else { knix_windows_time::wake_at(timer.schedule.clock, timer.schedule.deadline - now, now_ms, wake); }
    }
    return changed;
}

fn ioctl(table: knix_resources::DescriptorTable&, timers: Timers&, memory: const knix_execution::GuestMemory&,
         code: const knix_x64_code::CodeMap&, fd: knix_resources::GuestFd, request: u64, address: u64) -> i64 {
    if request != SET_TICKS { return knix_windows_io::flags_ioctl(table, memory, code, fd, request, address); }
    if knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_READ) < COUNTER_BYTES {
        return knix_abi::ERR_FAULT;
    }
    var bytes: u8[COUNTER_BYTES] = [0; COUNTER_BYTES];
    knix_windows_code::read(code, address, bytes[..]);
    let ticks = knix_elf::le64(bytes[..], 0);
    if ticks == 0 { return knix_abi::ERR_INVAL; }
    let index = knix_resources::slot(table, fd);
    let timer: knix_timer_descriptors::Timer& = timers.entries[index];
    if knix_timer_descriptors::consume_cancellation(timer) { return knix_abi::ERR_CANCELED; }
    knix_timer_descriptors::restore_ticks(timer, ticks);
    publish(table.descriptions[index], timer);
    return 0;
}

fn submit(requests: knix_windows_io::IoRequests&, slot: i64, table: knix_resources::DescriptorTable&, timers: Timers&,
          memory: const knix_execution::GuestMemory&, code: const knix_x64_code::CodeMap&, index: i64,
          operation: u64, address: u64, count: u64, wake: i64&) -> i64 {
    var request = knix_windows_io::IoRequest { index, operation, address, count };
    if operation == knix_abi::SYS_READV {
        var spans: knix_windows_io::WriteSpan[>..] = [];
        let status = knix_windows_io::load_vectors(memory, code, address, count, spans, true);
        if status < 0 { return status; }
        request.length = knix_windows_io::save_vectors(requests, slot, spans[..]);
        if request.length == 0 { return 0; }
        request.vector_count = spans.len;
    } else if !knix_windows_io::user_range(address, count) { return knix_abi::ERR_FAULT; }
    if request.length < COUNTER_BYTES { return knix_abi::ERR_INVAL; }
    knix_windows_io::hold(requests, slot, table, request);
    return resume(requests, slot, table, timers, memory, wake, true);
}

fn resume(requests: knix_windows_io::IoRequests&, slot: i64, table: knix_resources::DescriptorTable&, timers: Timers&,
          memory: const knix_execution::GuestMemory&, wake: i64&, initial: bool = false) -> i64 {
    let request = requests.entries[slot];
    let file: knix_resources::OpenFileDescription& = table.descriptions[request.description];
    let timer: knix_timer_descriptors::Timer& = timers.entries[request.description];
    if initial && !timer.expired && timer.schedule.deadline >= 0 {
        let now = knix_windows_time::now(timer.schedule.clock);
        if knix_timer_descriptors::expire(timer, now) { wake = 0; }
    }
    let nonblocking = initial && (file.status_flags & knix_io::O_NONBLOCK) != 0;
    if timer.ticks == 0 && !nonblocking { return knix_windows_io::WAIT; }
    let single: knix_windows_io::WriteSpan[1] = [knix_windows_io::WriteSpan { request.address, request.length }];
    let begin = slot * knix_windows_io::MAX_IOV;
    let spans: const knix_windows_io::WriteSpan[:] = if request.vector_count != 0 {
        requests.vectors[begin..begin + request.vector_count]
    } else { single[..] };
    let result = read(timer, memory, spans, wake, nonblocking);
    publish(file, timer);
    knix_windows_io::finish(requests, slot, table);
    return result;
}

fn read(timer: knix_timer_descriptors::Timer&, memory: const knix_execution::GuestMemory&,
        spans: const knix_windows_io::WriteSpan[:], wake: i64&, nonblocking: bool) -> i64 {
    if knix_timer_descriptors::consume_cancellation(timer) {
        if timer.expired { timer.schedule.deadline = -1; }
        timer.ticks = 0;
        timer.expired = false;
        return knix_abi::ERR_CANCELED;
    }
    if timer.ticks == 0 { return knix_abi::ERR_AGAIN; }
    if timer.expired && timer.schedule.interval != 0 {
        let now = knix_windows_time::now(timer.schedule.clock);
        if now < 0 { return knix_abi::ERR_IO; }
        if knix_timer_descriptors::rearm(timer, now) { wake = 0; }
    }
    let ticks = timer.ticks;
    timer.ticks = 0;
    timer.expired = false;
    if ticks == 0 { return if nonblocking { knix_abi::ERR_AGAIN } else { 0 }; }
    var bytes: u8[COUNTER_BYTES] = [0; COUNTER_BYTES];
    knix_stat::put_field(bytes[..], 0, ticks, COUNTER_BYTES);
    let copied = knix_windows_io::copy_to_guest(memory, spans, 0, bytes[..]);
    return if copied == 0 { knix_abi::ERR_FAULT } else { copied };
}
