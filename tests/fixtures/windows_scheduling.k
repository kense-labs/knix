import knix_core from "../../src";
import fixtures from ".";
import fixtures.futex_waitv_calls;
import fixtures.pthread_api;
import knix_core.shim.linux_clock;

namespace raw = knix_fixture_waitv;
namespace pthread = knix_pthread;

let FIFO: u64 = 1;
let ROUND_ROBIN: u64 = 2;
let RESET_ON_FORK: u64 = 0x40000000;
let PEER: u64 = 0;
let HIGH: u64 = 4;
let RELEASE: u64 = 8;
let START_MS: u64 = 12;
let RESULT_MS: u64 = 16;
let DESTINATION: u64 = 20;

extern fn knix_fixture_copy_memory(target: u64, source: u64, length: u64);

fn policy(tid: u64 = 0) -> i64 { return raw::call(145, 120, tid); }
fn yield_cpu() -> i64 { return raw::call(24, 124); }

fn set_policy(kind: u64, priority: u32, tid: u64 = 0) -> i64 {
    let data: u32[1] = [priority];
    return raw::call(144, 119, tid, kind, raw::address(bytes_of(data)));
}

fn set_priority(priority: u32, tid: u64 = 0) -> i64 {
    let data: u32[1] = [priority];
    return raw::call(142, 118, tid, raw::address(bytes_of(data)));
}

fn priority(tid: u64 = 0) -> i64 {
    var data: u32[1] = [0xffffffff];
    let status = raw::call(143, 121, tid, raw::address(bytes_of(data)));
    return if status == 0 { data[0] } else { status };
}

fn interval(tid: u64 = 0) -> i64 {
    var time: u8[16] = [0; 16];
    let status = raw::call(148, 127, tid, raw::address(time[..]));
    return if status == 0 { knix_linux_clock::decode_duration(time[..]) } else { status };
}

fn milliseconds() -> i64 {
    var time: u8[16] = [0; 16];
    if raw::call(228, 113, 1, raw::address(time[..])) != 0 { return -1; }
    return knix_linux_clock::decode_duration(time[..]) / 1_000_000;
}

fn abi() -> i32 {
    let tid = raw::call(186, 178) as u64;
    if policy() != 0 || policy(tid) != 0 || priority(tid) != 0 || interval(tid) <= 0 { return 181; }
    for kind in [FIFO, ROUND_ROBIN] {
        if raw::call(147, 126, kind) != 1 || raw::call(146, 125, kind) != 99 { return 182; }
    }
    let normal_priority: u64[4] = [0, 3, 5, 6];
    for kind in normal_priority {
        if raw::call(147, 126, kind) != 0 || raw::call(146, 125, kind) != 0 { return 183; }
    }
    if raw::call(146, 125, 4) != -22 || raw::call(147, 126, FIFO | RESET_ON_FORK) != -22 ||
       set_policy(FIFO, 0) != -22 || set_policy(ROUND_ROBIN, 100) != -22 || set_priority(1) != -22 { return 184; }
    if interval(0xffffffff) != -22 || interval(0x7fffffff) != -3 ||
       raw::call(148, 127, 0, 0) != -14 || raw::call(148, 127, 0, 1) != -14 ||
       raw::call(143, 121, 0, 0) != -22 || raw::call(144, 119, 0x7fffffff, FIFO, 1) != -14 { return 185; }
    return 0;
}

fn read(at: u64) -> u32 { return pthread::knix_fixture_read_word(at); }
fn record(at: u64, value: u32) { pthread::knix_fixture_write_word(at, value); }

fn wait_child(child: i64) -> bool {
    var status: u32[1] = [0xffffffff];
    return raw::call(61, 260, child as u64, raw::address(bytes_of(status))) == child && status[0] == 0;
}

fn fifo_peer(words: u64) -> i32 {
    if policy() != 1 || priority() != 40 || interval() != 0 { return 201; }
    record(words + PEER, 1);
    if yield_cpu() != 0 { return 202; }
    record(words + PEER, 2);
    return 0;
}

fn fifo_high(words: u64) -> i32 {
    if policy() != 1 || priority() != 60 || interval() != 0 { return 203; }
    record(words + HIGH, 1);
    if raw::futex(words + RELEASE, 0, 0) != 0 || read(words + RELEASE) != 1 { return 204; }
    record(words + HIGH, 2);
    return 0;
}

fn fifo(words: u64) -> i32 {
    if set_policy(FIFO, 40) != 0 || policy() != 1 || priority() != 40 || interval() != 0 { return 205; }
    let peer = raw::call(56, 220, 17);
    if peer == 0 { return fifo_peer(words); }
    if peer < 0 || policy(peer as u64) != 1 || priority(peer as u64) != 40 { return 206; }
    let higher = raw::call(56, 220, 17);
    if higher == 0 { return fifo_high(words); }
    if higher < 0 { return 207; }
    let start = milliseconds();
    for _ in 20_000_000 {
        if read(words + PEER) != 0 || read(words + HIGH) != 0 { return 208; }
        if milliseconds() - start >= 120 { break; }
    }
    if milliseconds() - start < 120 { return 209; }
    // The parent resumes ahead of its equal-priority peer when the higher-priority task blocks.
    if set_priority(60, higher as u64) != 0 || read(words + HIGH) != 1 || read(words + PEER) != 0 { return 210; }
    record(words + RELEASE, 1);
    if raw::futex(words + RELEASE, raw::WAKE, 1) != 1 || read(words + HIGH) != 2 || read(words + PEER) != 0 {
        return 211;
    }
    if yield_cpu() != 0 || read(words + PEER) != 1 { return 212; }
    return if wait_child(higher) && wait_child(peer) && read(words + PEER) == 2 { 0 } else { 213 };
}

fn round_robin(words: u64) -> i32 {
    if set_policy(ROUND_ROBIN, 40) != 0 || policy() != 2 || priority() != 40 || interval() != 100_000_000 { return 214; }
    let started = milliseconds();
    if started < 0 { return 215; }
    record(words + START_MS, ((started as u64) & 0xffffffff) as u32);
    let child = raw::call(56, 220, 17);
    if child == 0 {
        if policy() != 2 || priority() != 40 || interval() != 100_000_000 { return 216; }
        let now = milliseconds();
        if now < 0 { return 217; }
        let elapsed = (((now as u64) & 0xffffffff) + 0x100000000 - read(words + START_MS)) & 0xffffffff;
        record(words + RESULT_MS, elapsed as u32);
        record(words + PEER, 1);
        return 0;
    }
    if child < 0 || read(words + PEER) != 0 { return 218; }
    // The scheduler has to rotate at code checkpoints while this thread makes no system calls.
    for _ in 200_000_000 { if read(words + PEER) != 0 { break; } }
    let elapsed = read(words + RESULT_MS);
    return if read(words + PEER) == 1 && elapsed >= 75 && elapsed < 2000 && wait_child(child) { 0 } else { 219 };
}

fn reset_on_fork() -> i32 {
    if set_policy(FIFO | RESET_ON_FORK, 40) != 0 || policy() != 0x40000001 ||
       set_priority(41) != 0 || priority() != 41 || policy() != 0x40000001 { return 221; }
    let child = raw::call(56, 220, 17);
    if child == 0 { return if policy() == 0 && priority() == 0 && interval() > 0 { 0 } else { 222 }; }
    if child < 0 || policy(child as u64) != 0 || !wait_child(child) { return 223; }
    var thread: u64 = 0;
    var result: u64 = 0;
    if !pthread::create(thread, 0) || pthread::pthread_join(thread, result) != 0 || result != 0 { return 224; }
    return if policy() == 0x40000001 && priority() == 41 && set_policy(FIFO, 41) == 0 && policy() == 1 { 0 } else { 225 };
}

fn exec_policy() -> i32 {
    if set_policy(FIFO | RESET_ON_FORK, 40) != 0 { return 226; }
    let path = raw::address("/sched-self\0");
    let argv: u64[3] = [path, raw::address("x\0"), 0];
    raw::call(59, 221, path, raw::address(bytes_of(argv)), 0);
    return 227;
}

fn start_waiter(words: u64, rank: u32, mark: u32, count: i64) -> i64 {
    let futex = words + RELEASE;
    let child = raw::call(56, 220, 17);
    if child == 0 {
        let waited = raw::futex(futex, 0, 0);
        record(words + PEER, mark);
        raw::call(231, 94, if waited == 0 { 0 } else { 230 });
        return -1;
    }
    if child < 0 || set_priority(rank, child as u64) != 0 || raw::futex(futex, raw::REQUEUE, 0, 3, futex) != count { return -1; }
    return child;
}

fn futex_priority(words: u64) -> i32 {
    if set_policy(FIFO, 10) != 0 { return 231; }
    let low = start_waiter(words, 20, 1, 1);
    let high = start_waiter(words, 60, 2, 2);
    let middle = start_waiter(words, 40, 3, 3);
    if low < 0 || high < 0 || middle < 0 { return 232; }
    let source = words + RELEASE;
    let target = words + DESTINATION;
    if raw::futex(source, raw::WAKE, 1) != 1 || read(words + PEER) != 2 { return 233; }
    if raw::futex(source, raw::REQUEUE, 0, 1, target) != 1 ||
       raw::futex(target, raw::WAKE, 1) != 1 || read(words + PEER) != 3 { return 234; }
    if raw::futex(source, raw::WAKE, 1) != 1 || read(words + PEER) != 1 { return 235; }
    return if wait_child(high) && wait_child(middle) && wait_child(low) { 0 } else { 236 };
}

export fn knix_fixture_main(argc: i32, argv: const u64[2]&) -> i32 {
    if argc == 1 { return abi(); }
    var mode: u8[1] = [0];
    knix_fixture_copy_memory(raw::address(mode[..]), argv[1], 1);
    if mode[0] == 'd' {
        if set_policy(FIFO, 1) != -1 || set_policy(ROUND_ROBIN, 1) != -1 || policy() != 0 { return 186; }
        return if set_policy(RESET_ON_FORK, 0) == 0 && set_policy(0, 0) == -1 && policy() == 0x40000000 { 0 } else { 187 };
    }
    if mode[0] == 'c' { return reset_on_fork(); }
    if mode[0] == 'e' { return exec_policy(); }
    if mode[0] == 'x' { return if policy() == 0x40000001 && priority() == 40 && interval() == 0 { 0 } else { 228 }; }
    let mapping = raw::call(9, 222, 0, 4096, 3, 0x21, 0xffffffffffffffff);
    if mapping < 0 { return 229; }
    if mode[0] == 'p' { return futex_priority(mapping as u64); }
    return if mode[0] == 'f' { fifo(mapping as u64) } else { round_robin(mapping as u64) };
}
