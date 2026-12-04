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
    let stack = call(knix_abi::SYS_MMAP, 0, 4096, 3, 0x22, 0xffffffffffffffff);
    if stack < 0 { return 219; }
    var clear: u32[1] = [1];
    var result: i64[1] = [0];
    let tid = knix_fixture_timer_thread((stack as u64) + 4096, address(bytes_of(clear)), address(bytes_of(result)));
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

export fn knix_fixture_main(argc: i32) -> i32 {
    if argc == 1 { return lifecycle(); }
    if argc == 2 { return queued(); }
    if argc == 3 { return periodic(); }
    if argc == 4 { return busy(); }
    if argc == 5 { return directed(); }
    if argc == 6 { return legacy(); }
    if argc == 7 { return kills_wait(); }
    if argc == 8 { return start_exec(); }
    return after_exec();
}
