import futex_pi_state;
import futex_waitv_calls;
import pthread_api;

namespace knix_fixture_pi_requeue;
namespace pi = knix_fixture_pi;
namespace raw = knix_fixture_waitv;
namespace pthread = knix_pthread;

let CONDITION: u64 = 4;
let ALTERNATE_MUTEX: u64 = 8;
let MODE: u64 = 12;
let DONE: u64 = 16;
let TARGET_OWNER: u64 = 20;
let LOCAL_HELD: u32 = 0;
let LOCAL_FREE: u32 = 1;
let SIGNAL_BEFORE: u32 = 2;
let SIGNAL_AFTER: u32 = 3;
let TIMEOUT_AFTER: u32 = 4;
let OWNER_EXIT: u32 = 5;
let SIGUSR1: u64 = 10;

extern fn knix_fixture_futex_handler() -> u64;
extern fn knix_fixture_futex_handled() -> i32;

fn delay(nanoseconds: u64 = 1_000_000) {
    let time: u64[2] = [0, nanoseconds];
    if raw::call(35, 101, raw::address(bytes_of(time))) < 0 { pi::pause(); }
}

fn queued(address: u64, scope: u64) -> bool {
    for _ in 400 {
        let result = raw::futex(address, scope | raw::WAKE, 1);
        if result == -22 { return true; }
        if result != 0 { return false; }
        delay();
    }
    return false;
}

fn wait(source: u64, target: u64, scope: u64, deadline: u64 = 0) -> i64 {
    return raw::call(202, 98, source, scope | 11, 0, deadline, target, 0);
}

fn move(source: u64, target: u64, scope: u64, more: u64 = 0, expected: u64 = 0) -> i64 {
    return raw::call(202, 98, source, scope | 12, 1, more, target, expected);
}

fn deadline_after(clock: u64, nanoseconds: u64, time: u64[2]&) -> bool {
    if raw::call(228, 113, clock, raw::address(bytes_of(time))) != 0 { return false; }
    let delay = time[1] + nanoseconds;
    time[0] += delay / 1_000_000_000;
    time[1] = delay % 1_000_000_000;
    return true;
}

fn finish_lock(target: u64, scope: u64, expect_waiters: bool) -> bool {
    let actual = pthread::knix_fixture_read_word(target);
    return actual == (pi::tid() | (if expect_waiters { pi::WAITERS } else { 0 })) &&
           pi::operation(target, pi::UNLOCK, 0, scope) == 0;
}
