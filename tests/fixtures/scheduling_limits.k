import knix_core from "../../src";
import fixtures from ".";
import fixtures.fair_scheduling_calls;
import fixtures.futex_waitv_calls;
import fixtures.pthread_api;
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_scheduling;

namespace fair = knix_fixture_fair;
namespace raw = knix_fixture_waitv;
namespace abi = knix_sched_abi;

let NICE: u64 = 13;
let RTPRIO: u64 = 14;
let FIFO_TEST: u32 = 1;
let RR_TEST: u32 = 2;

extern fn knix_fixture_copy_memory(target: u64, source: u64, length: u64);

fn limit(resource: u64, soft: u64, hard: u64, pid: u64 = 0, legacy: bool = false) -> i64 {
    let pair: u64[2] = [soft, hard];
    let address = raw::address(bytes_of(pair));
    return if legacy { raw::call(160, 164, resource, address) } else { raw::call(302, 261, pid, resource, address) };
}

fn check_limit(resource: u64, soft: u64, hard: u64, pid: u64 = 0, legacy: bool = false) -> bool {
    var pair: u64[2] = [0xffffffffffffffff, 0xffffffffffffffff];
    let address = raw::address(bytes_of(pair));
    let status = if legacy { raw::call(97, 163, resource, address) } else { raw::call(302, 261, pid, resource, 0, address) };
    return status == 0 && pair[0] == soft && pair[1] == hard;
}

fn scheduler(policy: u64, priority: u32) -> i64 {
    let parameter: u32[1] = [priority];
    return raw::call(144, 119, 0, policy, raw::address(bytes_of(parameter)));
}

fn set_priority(priority: u32) -> i64 {
    let parameter: u32[1] = [priority];
    return raw::call(142, 118, 0, raw::address(bytes_of(parameter)));
}

fn default_limits() -> i32 {
    let pid = raw::call(39, 172) as u64;
    if !check_limit(NICE, 0, 0, pid) || !check_limit(RTPRIO, 0, 0, 0, true) { return 41; }
    if limit(NICE, 0, 1) != -1 || limit(RTPRIO, 1, 1) != -1 || limit(NICE, 1, 0) != -22 { return 42; }
    if raw::call(302, 261, 0x7fffffff, NICE) != -3 || raw::call(97, 163, NICE, 1) != -14 ||
       raw::call(160, 164, RTPRIO, 0) != -14 || raw::call(302, 261, 0, 128) != -22 { return 43; }
    if fair::set_nice(5) != 0 || fair::set_nice(4) != -13 || scheduler(abi::FIFO, 1) != -1 { return 44; }
    return 0;
}

fn granted_limits() -> i32 {
    if !check_limit(NICE, 0, 20, 0, true) || !check_limit(RTPRIO, 0, 40) { return 45; }
    var pair: u64[2] = [19, 20];
    let pointer = raw::address(bytes_of(pair));
    if raw::call(302, 261, 0, NICE, pointer, pointer) != 0 || pair[0] != 0 || pair[1] != 20 ||
       !check_limit(NICE, 19, 20) { return 46; }
    if fair::set_nice(6) != 0 || fair::set_nice(1) != 0 || fair::set_nice(0) != -13 ||
       fair::set_attributes(abi::OTHER, 0, 0) != -1 { return 47; }
    if limit(NICE, 20, 20, 0, true) != 0 || fair::set_attributes(abi::OTHER, 0, 0) != 0 ||
       fair::get_nice() != 20 || scheduler(abi::IDLE, 0) != 0 { return 48; }
    if limit(NICE, 19, 19) != 0 || scheduler(abi::BATCH, 0) != -1 || limit(NICE, 19, 20) != -1 ||
       fair::set_nice(1) != 0 || scheduler(abi::BATCH, 0) != 0 { return 49; }

    if limit(RTPRIO, 30, 40, 0, true) != 0 || scheduler(abi::FIFO, 30) != 0 || set_priority(31) != -1 { return 50; }
    if limit(RTPRIO, 0, 40) != 0 || set_priority(29) != 0 ||
       scheduler(abi::ROUND_ROBIN, 29) != -1 || scheduler(abi::FIFO, 29) != 0 { return 51; }
    if limit(RTPRIO, 1, 40) != 0 || scheduler(abi::ROUND_ROBIN, 29) != 0 || set_priority(30) != -1 ||
       scheduler(abi::OTHER, 0) != 0 { return 52; }

    var words: u32[4] = [0; 4];
    let state = raw::address(bytes_of(words));
    var thread: u64 = 0;
    var status: u64 = 0;
    if !knix_pthread::create(thread, state) || knix_pthread::pthread_join(thread, status) != 0 || status != 0 { return 53; }
    if !check_limit(RTPRIO, 22, 29) || limit(RTPRIO, 1, 40) != -1 { return 54; }
    return 0;
}

fn realtime(round_robin: bool) -> i32 {
    let policy = if round_robin { abi::ROUND_ROBIN } else { abi::FIFO };
    if limit(RTPRIO, 30, 40) != 0 || scheduler(policy, 30) != 0 { return 55; }
    var words: u32[4] = [0, if round_robin { RR_TEST } else { FIFO_TEST }, 0, 0];
    let state = raw::address(bytes_of(words));
    var thread: u64 = 0;
    if !knix_pthread::create(thread, state) { return 56; }
    let start = fair::milliseconds();
    let deadline = start + (if round_robin { 900 } else { 180 });
    if start < 0 { return 57; }
    fair::work(state, deadline);
    if round_robin {
        if fair::read(state + fair::STOP) != 1 { return 58; }
    } else {
        if fair::read(state + fair::STOP) != 0 || raw::call(24, 124) != 0 || fair::read(state + fair::STOP) != 1 { return 59; }
    }
    var status: u64 = 0;
    if knix_pthread::pthread_join(thread, status) != 0 || status != 0 { return 60; }
    return 0;
}

fn pipe() -> i32, i32, i64 {
    var fds: i32[2] = [-1, -1];
    let status = raw::call(293, 59, raw::address(bytes_of(fds)));
    return fds[0], fds[1], status;
}

fn receive(fd: i32) -> bool {
    var data: u8[1] = [0];
    let call = knix_linux_kernel::number(0, 63);
    let got = knix_linux_kernel::knix_linux_syscall(call, fd as u64, raw::address(data[..]), 1, 0, 0, 0);
    return got == 1 && data[0] == 'x';
}

fn send(fd: i32) -> bool {
    return raw::call(1, 64, fd as u64, raw::address("x"), 1) == 1;
}

fn child_status(pid: u64) -> i32 {
    var status: u32[1] = [0xffffffff];
    if raw::call(61, 260, pid, raw::address(bytes_of(status))) != (pid as i64) { return 68; }
    return if (status[0] & 0xff) == 0 { (status[0] >> 8) as i32 } else { 69 };
}

fn process_limits() -> i32 {
    if limit(NICE, 20, 20) != 0 { return 61; }
    let ready_read, ready_write, first = pipe();
    let done_read, done_write, second = pipe();
    if first != 0 || second != 0 { return 62; }
    let child = raw::call(56, 220, 17);
    if child == 0 {
        raw::call(3, 57, ready_read as u64);
        raw::call(3, 57, done_write as u64);
        if !check_limit(NICE, 20, 20) { return 71; }
        if limit(NICE, 0, 0) != 0 { return 72; }
        if fair::set_nice(6) != 0 { return 73; }
        if !send(ready_write) { return 74; }
        return if receive(done_read) && check_limit(NICE, 0, 0) && fair::get_nice() == 14 { 0 } else { 64 };
    }
    if child < 0 { return 65; }
    raw::call(3, 57, ready_write as u64);
    raw::call(3, 57, done_read as u64);
    let pid = child as u64;
    if !receive(ready_read) {
        raw::call(3, 57, done_write as u64);
        let child_error = child_status(pid);
        return if child_error >= 71 && child_error <= 74 { child_error } else { 75 };
    }
    if !check_limit(NICE, 20, 20) || !check_limit(NICE, 0, 0, pid) ||
       limit(NICE, 0, 20, pid) != -1 || fair::set_nice(5, 0, pid) != -13 || !send(done_write) { return 66; }
    return child_status(pid);
}

export fn knix_fixture_main(argc: i32, argv: const u64[2]&) -> i32 {
    if argc == 1 { return default_limits(); }
    var mode: u8[1] = [0];
    knix_fixture_copy_memory(raw::address(mode[..]), argv[1], 1);
    if mode[0] == 'f' || mode[0] == 'r' { return realtime(mode[0] == 'r'); }
    if mode[0] == 'p' { return process_limits(); }
    return granted_limits();
}
