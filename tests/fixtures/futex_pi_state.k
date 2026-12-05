import futex_waitv_calls;
import pthread_api;

namespace knix_fixture_pi;
namespace raw = knix_fixture_waitv;
namespace pthread = knix_pthread;

let LOCK: u64 = 6;
let UNLOCK: u64 = 7;
let TRYLOCK: u64 = 8;
let LOCK2: u64 = 13;
let TID_MASK: u32 = 0x3fffffff;
let OWNER_DIED: u32 = 0x40000000;
let WAITERS: u32 = 0x80000000;
let ROLE_DISTANCE: u64 = 64;
let ROLE_DIRECT: u32 = 1;
let ROLE_DEATH: u32 = 2;
let ROLE_CHAIN: u32 = 3;
let ROLE_HIGH: u32 = 4;
let ROLE_MEDIUM: u32 = 5;
let ROLE: u64 = 12;
let MUTEX_B: u64 = 4;
let MARKER: u64 = 16;
let STARTED: u64 = 20;
let PARK: u64 = 24;
let OWNER: u64 = 28;

extern fn knix_fixture_copy_memory(target: u64, source: u64, bytes: u64);

fn tid() -> u32 { return raw::call(186, 178) as u32; }

fn operation(at: u64, command: u64, timeout: u64 = 0, private: u64 = raw::PRIVATE) -> i64 {
    return raw::futex(at, command | private, 0, timeout);
}

fn acquire(at: u64, private: u64 = raw::PRIVATE) -> i64 {
    var time: u64[2] = [0, 0];
    let deadline = raw::address(bytes_of(time));
    if raw::call(228, 113, 1, deadline) != 0 { return -1; }
    time[0] += 2;
    return operation(at, LOCK2, deadline, private);
}

fn priority(number: u32, thread: u32 = 0) -> i64 {
    let argument: u32[1] = [number];
    return raw::call(144, 119, thread, if number > 0 { 2 } else { 0 }, raw::address(bytes_of(argument)));
}

fn pause() { raw::call(24, 124); }

fn chain_role(base: u64, at: u64, role: u32) -> u64 {
    pthread::knix_fixture_write_word(at + OWNER, tid());
    if raw::futex(at + PARK, 0, 0) != 0 { return 12; }
    if role == ROLE_CHAIN {
        let other = base + MUTEX_B;
        if operation(other, TRYLOCK, 0, 0) != 0 || acquire(base, 0) != 0 { return 4; }
        return if operation(base, UNLOCK, 0, 0) == 0 && operation(other, UNLOCK, 0, 0) == 0 { 0 } else { 5 };
    }
    if role == ROLE_HIGH {
        let other = base + MUTEX_B;
        if acquire(other, 0) != 0 { return 6; }
        return if operation(other, UNLOCK, 0, 0) == 0 { 0 } else { 11 };
    }
    let original = pthread::knix_fixture_read_word(base + OWNER);
    let owner = pthread::knix_fixture_read_word(base) & TID_MASK;
    pthread::knix_fixture_write_word(base + MARKER, if owner == original { 2 } else { 1 });
    return 0;
}
