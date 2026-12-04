import knix_core from "../../src";
import knix_core.domain.execution.signal_mask;
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_clock;
import knix_core.shim.linux_timers;
import knix_core.shim.linux_x86_64.syscall;

namespace time = knix_linux_clock;
let ALARM: u64 = knix_execution::SIG_ALARM;
let MASK: u64 = 1 << 13;
let TIMER_PATH = "/timers\0";
let THREAD_STACK_SIZE: u64 = 64 * 1024;

extern fn knix_fixture_timer_handler() -> u64;
extern fn knix_fixture_timer_restorer() -> u64;
extern fn knix_fixture_timer_count() -> u64;
extern fn knix_fixture_timer_record(index: u64, words: u64[6]&);
extern fn knix_fixture_timer_spin();
extern fn knix_fixture_timer_thread(stack: u64, clear: u64, result: u64) -> i64;

fn address(bytes: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(bytes); }

fn call(operation: u64, a: u64 = 0, b: u64 = 0, c: u64 = 0, d: u64 = 0, e: u64 = 0) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(operation as u32, a, b, c, d, e, 0);
}

fn timer_create(clock: u64 = time::MONOTONIC, event: u64 = 0) -> i64 {
    var id: i32[1] = [-1];
    let result = call(knix_abi::SYS_TIMER_CREATE, clock, event, address(bytes_of(id)));
    return if result == 0 { id[0] } else { result };
}

fn arm(id: i64, value: u64, interval: u64 = 0, flags: u64 = 0, previous: u64 = 0) -> i64 {
    let second = time::NANOS_PER_SECOND as u64;
    let record: u64[4] = [interval / second, interval % second, value / second, value % second];
    return call(knix_abi::SYS_TIMER_SETTIME, id as u64, flags, address(bytes_of(record)), previous);
}

fn sleep(ns: u64) -> i64 {
    let request: u64[2] = [0, ns];
    return call(knix_abi::SYS_NANOSLEEP, address(bytes_of(request)));
}

fn install() -> bool {
    let action: u64[4] = [knix_fixture_timer_handler(), 0x14000004, knix_fixture_timer_restorer(), 0];
    return call(knix_abi::SYS_RT_SIGACTION, ALARM, address(bytes_of(action)), 0, 8) == 0;
}

fn set_mask(value: u64) -> bool {
    let bits: u64[1] = [value];
    return call(knix_abi::SYS_RT_SIGPROCMASK, 2, address(bytes_of(bits)), 0, 8) == 0;
}

fn pending() -> u64 {
    var bits: u64[1] = [0];
    let result = call(knix_abi::SYS_RT_SIGPENDING, address(bytes_of(bits)), 8);
    return if result == 0 { bits[0] } else { 0xffffffffffffffff };
}

fn suspend() -> i64 {
    let empty: u64[1] = [0];
    return call(knix_abi::SYS_RT_SIGSUSPEND, address(bytes_of(empty)), 8);
}

fn lifecycle() -> i32 {
    let none: u64[8] = [0, (1 as u64) << 32, 0, 0, 0, 0, 0, 0];
    let id = timer_create(time::MONOTONIC, address(bytes_of(none)));
    if id < 0 || timer_create(99) != knix_abi::ERR_INVAL || timer_create(time::MONOTONIC, 1) != knix_abi::ERR_FAULT {
        return 201;
    }
    var settings: u64[4] = [1; 4];
    let record = address(bytes_of(settings));
    let handle = id as u64;
    if call(knix_abi::SYS_TIMER_GETTIME, handle, record) != 0 || settings[0] + settings[1] + settings[2] + settings[3] != 0 ||
       arm(id, 90_000_000, 80_000_000, 2, 1) != knix_abi::ERR_FAULT ||
       call(knix_abi::SYS_TIMER_GETTIME, handle, record) != 0 || settings[1] != 80_000_000 ||
       settings[3] == 0 || settings[3] > 90_000_000 { return 202; }
    if sleep(130_000_000) != 0 || call(knix_abi::SYS_TIMER_GETTIME, handle, record) != 0 ||
       settings[1] != 80_000_000 || settings[2] != 0 || settings[3] == 0 || settings[3] > 80_000_000 ||
       call(knix_abi::SYS_TIMER_GETOVERRUN, handle) != 0 { return 203; }
    let child = call(knix_abi::SYS_FORK);
    if child == 0 {
        return if call(knix_abi::SYS_TIMER_GETTIME, handle, record) == knix_abi::ERR_INVAL { 9 } else { 204 };
    }
    var status: u32[1] = [0];
    if child < 0 || call(knix_abi::SYS_WAIT4, child as u64, address(bytes_of(status))) != child || status[0] != 0x900 ||
       call(knix_abi::SYS_TIMER_DELETE, handle) != 0 || call(knix_abi::SYS_TIMER_GETTIME, handle, record) != knix_abi::ERR_INVAL {
        return 205;
    }
    return 0;
}

fn queued() -> i32 {
    if !install() || !set_mask(MASK) || call(knix_abi::SYS_RT_SIGSUSPEND, 0, 0) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_RT_SIGSUSPEND, 0, 8) != knix_abi::ERR_FAULT { return 206; }
    let payload: u64 = 0xfedcba9876543210;
    let event: u64[8] = [payload, ALARM, 0, 0, 0, 0, 0, 0];
    let first = timer_create(time::MONOTONIC, address(bytes_of(event)));
    let second = timer_create(time::REALTIME);
    let removed = timer_create();
    if first < 0 || second < 0 || removed < 0 || arm(first, 12_000_000) != 0 ||
       arm(second, 1, 0, 1) != 0 || arm(removed, 22_000_000) != 0 ||
       sleep(70_000_000) != 0 || pending() != MASK || knix_fixture_timer_count() != 0 ||
       call(knix_abi::SYS_TIMER_DELETE, removed as u64) != 0 { return 207; }
    if suspend() != knix_abi::ERR_INTR || pending() != MASK ||
       suspend() != knix_abi::ERR_INTR || pending() != 0 || knix_fixture_timer_count() != 2 { return 208; }
    var seen: u32 = 0;
    for i in 2 {
        var record: u64[6] = [0; 6];
        knix_fixture_timer_record(i as u64, record);
        if record[0] != ALARM || record[1] != knix_execution::SI_TIMER || record[3] != 0 { return 209; }
        if record[2] == (first as u64) && record[4] == payload { seen |= 1; }
        if record[2] == (second as u64) && record[4] == (second as u64) { seen |= 2; }
    }
    return if seen == 3 { 0 } else { 210 };
}

fn periodic() -> i32 {
    if !install() || !set_mask(MASK) { return 211; }
    let id = timer_create();
    if id < 0 || arm(id, 12_000_000, 12_000_000) != 0 || sleep(105_000_000) != 0 ||
       call(knix_abi::SYS_TIMER_GETOVERRUN, id as u64) != 0 || suspend() != knix_abi::ERR_INTR ||
       knix_fixture_timer_count() != 1 { return 212; }
    var record: u64[6] = [0; 6];
    knix_fixture_timer_record(0, record);
    if record[1] != knix_execution::SI_TIMER || record[2] != (id as u64) || record[3] < 6 ||
       call(knix_abi::SYS_TIMER_GETOVERRUN, id as u64) != (record[3] as i64) { return 213; }
    if sleep(42_000_000) != 0 || pending() != MASK || arm(id, 0) != 0 || pending() != 0 { return 214; }
    return 0;
}

fn busy() -> i32 {
    if !install() { return 215; }
    let id = timer_create();
    if id < 0 || arm(id, 150_000_000) != 0 { return 216; }
    knix_fixture_timer_spin();
    var record: u64[6] = [0; 6];
    knix_fixture_timer_record(0, record);
    return if knix_fixture_timer_count() == 1 && record[2] == (id as u64) { 0 } else { 217 };
}

fn directed() -> i32 {
    if !install() { return 218; }
    let stack = call(knix_abi::SYS_MMAP, 0, THREAD_STACK_SIZE, 3, 0x22, 0xffffffffffffffff);
    if stack < 0 { return 219; }
    var clear: u32[1] = [1];
    var result: i64[1] = [0];
    let tid = knix_fixture_timer_thread((stack as u64) + THREAD_STACK_SIZE, address(bytes_of(clear)), address(bytes_of(result)));
    if tid <= 0 { return 220; }
    let event: u64[8] = [23, ((knix_timer_abi::SIGEV_THREAD_ID as u64) << 32) | ALARM, tid as u64, 0, 0, 0, 0, 0];
    let id = timer_create(time::MONOTONIC, address(bytes_of(event)));
    if id < 0 || arm(id, 90_000_000) != 0 || sleep(240_000_000) != 0 || clear[0] != 0 ||
       result[0] != knix_abi::ERR_INTR || knix_fixture_timer_count() != 1 { return 221; }
    var record: u64[6] = [0; 6];
    knix_fixture_timer_record(0, record);
    return if record[2] == (id as u64) && record[4] == 23 && record[5] == (tid as u64) { 0 } else { 222 };
}

fn legacy() -> i32 {
    if !install() { return 223; }
    let request: u64[4] = [0, 0, 0, 180_000];
    var old: u64[4] = [0; 4];
    let spec = address(bytes_of(request));
    if call(knix_abi::SYS_SETITIMER, 0, spec, 1) != knix_abi::ERR_FAULT ||
       call(knix_abi::SYS_GETITIMER, 0, address(bytes_of(old))) != 0 || old[3] == 0 ||
       call(knix_abi::SYS_ALARM) != 1 || call(knix_abi::SYS_SETITIMER, 0, spec) != 0 ||
       sleep(600_000_000) != knix_abi::ERR_INTR || knix_fixture_timer_count() != 1 { return 224; }
    var record: u64[6] = [0; 6];
    knix_fixture_timer_record(0, record);
    if record[0] != ALARM || record[1] != 128 || call(knix_abi::SYS_ALARM) != 0 { return 225; }
    let repeated: u64[4] = [0, 180_000, 0, 20_000];
    if !set_mask(MASK) || call(knix_abi::SYS_SETITIMER, 0, address(bytes_of(repeated))) != 0 ||
       sleep(75_000_000) != 0 || pending() != MASK ||
       call(knix_abi::SYS_GETITIMER, 0, address(bytes_of(old))) != 0 || old[1] != 180_000 || old[2] + old[3] != 0 {
        return 231;
    }
    if suspend() != knix_abi::ERR_INTR || call(knix_abi::SYS_GETITIMER, 0, address(bytes_of(old))) != 0 ||
       old[1] != 180_000 || old[2] + old[3] == 0 || call(knix_abi::SYS_SETITIMER, 0, 0) != 0 { return 232; }
    return 0;
}

fn kills_wait() -> i32 {
    let event: u64[8] = [0, knix_execution::SIG_KILL, 0, 0, 0, 0, 0, 0];
    let id = timer_create(time::MONOTONIC, address(bytes_of(event)));
    if id < 0 || arm(id, 75_000_000) != 0 { return 226; }
    sleep(500_000_000);
    return 227;
}

fn start_exec() -> i32 {
    let id = timer_create();
    if id != 0 || call(knix_abi::SYS_ALARM, 3) != 0 { return 228; }
    let path = address(TIMER_PATH);
    let argv: u64[10] = [path, path, path, path, path, path, path, path, path, 0];
    call(knix_abi::SYS_EXECVE, path, address(bytes_of(argv)));
    return 229;
}

fn after_exec() -> i32 {
    var old: u64[4] = [0; 4];
    let addr = address(bytes_of(old));
    if call(knix_abi::SYS_TIMER_GETTIME, 0, addr) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_GETITIMER, 0, addr) != 0 || old[2] + old[3] == 0 ||
       call(knix_abi::SYS_ALARM) <= 0 { return 230; }
    return 0;
}

fn wait_signal(bits: u64, info: u64, timeout: u64) -> i64 {
    let set: u64[1] = [bits];
    return call(knix_abi::SYS_RT_SIGTIMEDWAIT, address(bytes_of(set)), info, timeout, 8);
}

fn synchronous_timer() -> i32 {
    if !install() || !set_mask(MASK) { return 233; }
    let bound: u64[2] = [1, 0];
    let payload: u64 = 0x181e123456789abc;
    let event: u64[8] = [payload, ALARM, 0, 0, 0, 0, 0, 0];
    let id = timer_create(time::MONOTONIC, address(bytes_of(event)));
    var info: u64[16] = [0; 16];
    let output = address(bytes_of(info));
    if id < 0 || arm(id, 35_000_000, 15_000_000) != 0 || wait_signal(MASK, output, address(bytes_of(bound))) != (ALARM as i64) ||
       info[0] != ALARM || info[1] != knix_execution::SI_TIMER || (info[2] & 0xffffffff) != (id as u64) || info[3] != payload {
        return 234;
    }
    if sleep(120_000_000) != 0 || pending() != MASK || wait_signal(MASK, output, 0) != (ALARM as i64) ||
       (info[2] >> 32) < 5 || call(knix_abi::SYS_TIMER_GETOVERRUN, id as u64) != ((info[2] >> 32) as i64) ||
       arm(id, 0) != 0 || pending() != 0 || knix_fixture_timer_count() != 0 { return 235; }
    let tid = call(knix_abi::SYS_GETTID);
    let directed: u64[8] = [payload, ((knix_timer_abi::SIGEV_THREAD_ID as u64) << 32) | ALARM, tid as u64, 0, 0, 0, 0, 0];
    let thread_timer = timer_create(time::MONOTONIC, address(bytes_of(directed)));
    if thread_timer < 0 || arm(thread_timer, 40_000_000) != 0 || wait_signal(MASK, 0, 0) != (ALARM as i64) ||
       knix_fixture_timer_count() != 0 { return 236; }
    return 0;
}

fn synchronous_order() -> i32 {
    let user1: u64 = 10;
    let user2: u64 = 12;
    let fault: u64 = 11;
    let child = knix_execution::SIG_CHILD;
    let bits = knix_execution::signal_bit(10) | knix_execution::signal_bit(12) |
               knix_execution::signal_bit(11) | knix_execution::signal_bit(child as i32);
    let pid = call(knix_abi::SYS_GETPID) as u64;
    let tid = call(knix_abi::SYS_GETTID) as u64;
    let uid = call(knix_abi::SYS_GETUID) as u64;
    if !set_mask(bits) || call(knix_abi::SYS_KILL, pid, user1) != 0 || call(knix_abi::SYS_TGKILL, pid, tid, user2) != 0 ||
       call(knix_abi::SYS_KILL, pid, fault) != 0 || call(knix_abi::SYS_KILL, pid, child) != 0 { return 237; }
    let poll: u64[2] = [0, 0];
    let invalid: u64[2] = [0, 1_000_000_000];
    var info: u64[16] = [0xffffffffffffffff; 16];
    let poll_at = address(bytes_of(poll));
    let output = address(bytes_of(info));
    if wait_signal(bits, output, address(bytes_of(invalid))) != knix_abi::ERR_INVAL ||
       wait_signal(bits, output, 1) != knix_abi::ERR_FAULT ||
       wait_signal(bits, output, poll_at) != (user2 as i64) || info[0] != user2 || info[1] != 0xfffffffa ||
       info[2] != (pid | (uid << 32)) || info[15] != 0 { return 238; }
    if wait_signal(bits, output, poll_at) != (fault as i64) || info[0] != fault || info[1] != 0 { return 239; }
    if wait_signal(bits, 1, poll_at) != knix_abi::ERR_FAULT { return 244; }
    if wait_signal(bits, 0, poll_at) != (child as i64) || wait_signal(bits, 0, poll_at) != knix_abi::ERR_AGAIN { return 245; }
    return 0;
}

fn synchronous_timeout() -> i32 {
    if !install() || call(knix_abi::SYS_RT_SIGTIMEDWAIT, 0, 0, 0, 16) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_RT_SIGTIMEDWAIT, 0, 0, 0, 8) != knix_abi::ERR_FAULT { return 240; }
    let id = timer_create();
    let bound: u64[2] = [0, 600_000_000];
    let never = knix_execution::signal_bit(10);
    if id < 0 || arm(id, 45_000_000) != 0 || wait_signal(never, 1, address(bytes_of(bound))) != knix_abi::ERR_INTR ||
       knix_fixture_timer_count() != 1 { return 241; }
    let delay: u64[2] = [0, 60_000_000];
    var before: u64[2] = [0; 2];
    var after: u64[2] = [0; 2];
    if call(knix_abi::SYS_CLOCK_GETTIME, time::MONOTONIC, address(bytes_of(before))) != 0 ||
       wait_signal(never, 1, address(bytes_of(delay))) != knix_abi::ERR_AGAIN ||
       call(knix_abi::SYS_CLOCK_GETTIME, time::MONOTONIC, address(bytes_of(after))) != 0 { return 242; }
    let elapsed = (after[0] - before[0]) * (time::NANOS_PER_SECOND as u64) + after[1] - before[1];
    return if elapsed >= delay[1] { 0 } else { 243 };
}

let SI_QUEUE: u64 = 0xffffffff;
let QUEUE_PAYLOAD: u64 = 0xffeeddccbbaa9988;
let QUEUE_SIGNAL: u64 = 35;

fn send_queued(pid: u64, number: u64, data: const u64[:], tid: u64 = 0) -> i64 {
    let info = address(bytes_of(data));
    if tid != 0 { return call(knix_abi::SYS_RT_TGSIGQUEUEINFO, pid, tid, number, info); }
    return call(knix_abi::SYS_RT_SIGQUEUEINFO, pid, number, info);
}

fn receive_queued(bits: u64, number: u64, expected: const u64[:], timeout: u64) -> bool {
    var info: u64[16] = [0xffffffffffffffff; 16];
    if wait_signal(bits, address(bytes_of(info)), timeout) != (number as i64) ||
       info[0] != ((expected[0] & 0xffffffff00000000) | number) { return false; }
    for i in 1..6 { if info[i] != expected[i] { return false; } }
    for i in 6..16 { if info[i] != 0 { return false; } }
    return true;
}

fn realtime_payloads() -> i32 {
    let normal: u64 = 10;
    let bits = knix_execution::signal_bit(QUEUE_SIGNAL as i32) | knix_execution::signal_bit(normal as i32);
    let pid = call(knix_abi::SYS_GETPID) as u64;
    let uid = call(knix_abi::SYS_GETUID) as u64;
    var first: u64[16] = [0; 16];
    first[0] = 0x0000001700000299;
    first[1] = 0x89abcdef00000000 | SI_QUEUE;
    first[2] = (uid << 32) | pid;
    first[3] = QUEUE_PAYLOAD;
    first[4] = 0xdeaddeaddeaddead;
    first[5] = 0xcafe112233445566;
    first[6] = 1; // Linux ignores the expansion for recognized record layouts.
    var second = first;
    second[3] += 1;
    if !set_mask(bits) || send_queued(pid, QUEUE_SIGNAL, first[..]) != 0 || send_queued(pid, QUEUE_SIGNAL, second[..]) != 0 ||
       send_queued(pid, normal, first[..]) != 0 || send_queued(pid, normal, second[..]) != 0 { return 71; }
    let zero: u64[2] = [0, 0];
    let poll = address(bytes_of(zero));
    if !receive_queued(bits, normal, first[..], poll) || !receive_queued(bits, QUEUE_SIGNAL, first[..], poll) ||
       !receive_queued(bits, QUEUE_SIGNAL, second[..], poll) || wait_signal(bits, 0, poll) != knix_abi::ERR_AGAIN { return 72; }
    let info = address(bytes_of(first));
    if call(knix_abi::SYS_RT_SIGQUEUEINFO, pid, 0, info) != 0 ||
       call(knix_abi::SYS_RT_SIGQUEUEINFO, pid, 65, 1) != knix_abi::ERR_FAULT ||
       call(knix_abi::SYS_RT_SIGQUEUEINFO, pid, 65, info) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_RT_SIGQUEUEINFO, 0, QUEUE_SIGNAL, info) != knix_abi::ERR_SRCH ||
       call(knix_abi::SYS_RT_TGSIGQUEUEINFO, 0, pid, QUEUE_SIGNAL, 1) != knix_abi::ERR_FAULT ||
       call(knix_abi::SYS_RT_TGSIGQUEUEINFO, 0, pid, QUEUE_SIGNAL, info) != knix_abi::ERR_INVAL { return 73; }
    first[1] = 0xffffffc0;
    if send_queued(pid, QUEUE_SIGNAL, first[..]) != knix_abi::ERR_2BIG { return 74; }
    first[6] = 0;
    if send_queued(pid, QUEUE_SIGNAL, first[..]) != 0 || !receive_queued(bits, QUEUE_SIGNAL, first[..], poll) { return 75; }
    return 0;
}

fn queued_process() -> i32 {
    let shared: u64 = 10;
    let bits = knix_execution::signal_bit(10) | knix_execution::signal_bit(QUEUE_SIGNAL as i32);
    if !set_mask(bits) { return 76; }
    let pid = call(knix_abi::SYS_GETPID) as u64;
    let uid = call(knix_abi::SYS_GETUID) as u64;
    let first: u64[16] = [shared, SI_QUEUE, (uid << 32) | pid, QUEUE_PAYLOAD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    var second = first;
    second[0] = QUEUE_SIGNAL;
    second[3] += 1;
    let child = call(knix_abi::SYS_FORK);
    if child == 0 {
        let limit: u64[2] = [1, 0];
        let timeout = address(bytes_of(limit));
        return if receive_queued(bits, QUEUE_SIGNAL, second[..], timeout) &&
                  receive_queued(bits, shared, first[..], timeout) { 0 } else { 77 };
    }
    if child < 0 { return 78; }
    let target = child as u64;
    var reserved = first;
    reserved[1] = 0;
    if send_queued(target, shared, reserved[..]) != knix_abi::ERR_PERM { return 79; }
    reserved[1] = knix_execution::SI_TKILL;
    if send_queued(target, shared, reserved[..], target) != knix_abi::ERR_PERM ||
       send_queued(pid, QUEUE_SIGNAL, second[..], target) != knix_abi::ERR_SRCH ||
       send_queued(target, QUEUE_SIGNAL, second[..], target) != 0 || send_queued(target, shared, first[..]) != 0 { return 80; }
    var status: u32[1] = [0xffffffff];
    return if call(knix_abi::SYS_WAIT4, target, address(bytes_of(status))) == child && status[0] == 0 { 0 } else { 81 };
}

fn queued_thread() -> i32 {
    if !install() { return 82; }
    let stack = call(knix_abi::SYS_MMAP, 0, THREAD_STACK_SIZE, 3, 0x22, 0xffffffffffffffff);
    if stack < 0 { return 83; }
    var clear: u32[1] = [1];
    var result: i64[1] = [0];
    let tid = knix_fixture_timer_thread((stack as u64) + THREAD_STACK_SIZE, address(bytes_of(clear)), address(bytes_of(result)));
    let pid = call(knix_abi::SYS_GETPID) as u64;
    let uid = call(knix_abi::SYS_GETUID) as u64;
    let data: u64[16] = [ALARM, SI_QUEUE, (uid << 32) | pid, QUEUE_PAYLOAD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    if tid <= 0 || sleep(60_000_000) != 0 || send_queued(pid, ALARM, data[..], tid as u64) != 0 ||
       sleep(230_000_000) != 0 || clear[0] != 0 || result[0] != knix_abi::ERR_INTR || knix_fixture_timer_count() != 1 { return 84; }
    var record: u64[6] = [0; 6];
    knix_fixture_timer_record(0, record);
    return if record[0] == ALARM && record[1] == SI_QUEUE && record[2] == pid && record[3] == uid &&
              record[4] == QUEUE_PAYLOAD && record[5] == (tid as u64) { 0 } else { 85 };
}

fn queued_timer_code() -> i32 {
    if !set_mask(MASK) { return 86; }
    let id = timer_create();
    if id < 0 || arm(id, 30_000_000) != 0 || sleep(75_000_000) != 0 || pending() != MASK { return 87; }
    let pid = call(knix_abi::SYS_GETPID) as u64;
    let tid = call(knix_abi::SYS_GETTID) as u64;
    let record: u64[16] = [ALARM, knix_execution::SI_TIMER, ((77 as u64) << 32) | (id as u64), QUEUE_PAYLOAD,
                          0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let zero: u64[2] = [0, 0];
    let poll = address(bytes_of(zero));
    if send_queued(pid, ALARM, record[..], tid) != 0 || !receive_queued(MASK, ALARM, record[..], poll) ||
       call(knix_abi::SYS_TIMER_GETOVERRUN, id as u64) != 0 { return 88; }
    if send_queued(pid, ALARM, record[..], tid) != 0 || call(knix_abi::SYS_TIMER_DELETE, id as u64) != 0 ||
       !receive_queued(MASK, ALARM, record[..], poll) || wait_signal(MASK, 0, poll) != knix_abi::ERR_AGAIN { return 89; }
    return 0;
}

export fn knix_fixture_main(argc: i32) -> i32 {
    if argc == 1 { return lifecycle(); }
    if argc == 2 { return queued(); }
    if argc == 3 { return periodic(); }
    if argc == 4 { return busy(); }
    if argc == 5 { return directed(); }
    if argc == 6 { return legacy(); }
    if argc == 7 { return kills_wait(); }
    if argc == 8 { return start_exec(); }
    if argc == 9 { return after_exec(); }
    if argc == 10 { return synchronous_timer(); }
    if argc == 11 { return synchronous_order(); }
    if argc == 12 { return synchronous_timeout(); }
    if argc == 13 { return realtime_payloads(); }
    if argc == 14 { return queued_process(); }
    if argc == 15 { return queued_thread(); }
    return queued_timer_code();
}
