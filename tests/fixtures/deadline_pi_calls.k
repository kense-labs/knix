import knix_core from "../../src";
import fair_scheduling_calls;
import futex_waitv_calls;
import knix_core.shim.linux_scheduling;

namespace knix_fixture_deadline_pi;
namespace fair = knix_fixture_fair;
namespace raw = knix_fixture_waitv;
namespace abi = knix_sched_abi;

let LOCK_PI: u64 = 6;
let UNLOCK_PI: u64 = 7;
let WAIT_REQUEUE_PI: u64 = 11;
let CMP_REQUEUE_PI: u64 = 12;
let WAITERS: u32 = 0x80000000;

let FIRST: u64 = 4;
let DONOR_READY: u64 = 8;
let FIFO_READY: u64 = 12;
let FIFO_START: u64 = 16;
let FIFO_RAN: u64 = 20;
let CONDITION: u64 = 24;
let REQUEUE: u64 = 28;
let SHARED: u64 = 32;

let LATER: u64 = 1;
let EARLIER: u64 = 2;
let FIFO: u64 = 3;

fn futex(word: u64, operation: u64, value: u64, moves: u64 = 0, target: u64 = 0) -> i64 {
    let base = word & ~(4095 as u64);
    let flags = if fair::read(base + SHARED) != 0 { 0 } else { raw::PRIVATE };
    return raw::futex(word, operation | flags, value, moves, target);
}

fn mark(word: u64, value: u32) {
    fair::store(word, value);
    futex(word, raw::WAKE, 1);
}

fn await_change(word: u64, previous: u32) {
    while fair::read(word) == previous { futex(word, 0, previous); }
}

fn run_worker(argument: u64) -> i32 {
    let state = argument & ~(4095 as u64);
    let role = argument & 4095;
    if role == FIFO {
        let priority: u32[1] = [40];
        if raw::call(144, 119, 0, abi::FIFO, raw::address(bytes_of(priority))) != 0 { return 41; }
        mark(state + FIFO_READY, 1);
        await_change(state + FIFO_START, 0);
        fair::store(state + FIFO_RAN, 1);
        return 0;
    }

    var data: u8[abi::ATTR_BYTES] = [0; abi::ATTR_BYTES];
    let deadline: u64 = if role == LATER { 350_000_000 } else { 120_000_000 };
    let attr = abi::Attributes { policy: abi::DEADLINE, runtime: 40_000_000, deadline: deadline, period: 450_000_000 };
    abi::encode_attributes(data[..], abi::ATTR_BYTES, attr);
    if raw::call(314, 274, 0, raw::address(data[..])) != 0 { return 42; }
    mark(state + DONOR_READY, role as u32);
    let status = if fair::read(state + REQUEUE) != 0 { futex(state + CONDITION, WAIT_REQUEUE_PI, 0, 0, state) }
                 else { futex(state, LOCK_PI, 0) };
    if status != 0 { return 43; }
    if fair::read(state + FIRST) == 0 { fair::store(state + FIRST, role as u32); }
    return if futex(state, UNLOCK_PI, 0) == 0 { 0 } else { 44 };
}
