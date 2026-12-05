import knix_core from "../../src";
import fixtures from ".";
import fixtures.futex_pi_requeue_state;
import fixtures.futex_pi_state;
import fixtures.futex_waitv_calls;
import fixtures.pthread_api;

namespace rq = knix_fixture_pi_requeue;
namespace pi = knix_fixture_pi;
namespace raw = knix_fixture_waitv;
namespace pthread = knix_pthread;

let COUNT: u64 = 32;
let RECORD: u64 = 36;
let READY: u64 = 52;

struct SignalAction {
    handler: u64 = 0,
    mask: u64[16] = [0; 16],
    flags: i32 = 0,
    pad 4,
    restorer: u64 = 0,
}

extern fn sigaction(signal: i32, action: const SignalAction&, previous: u64) -> i32;

fn local_handoff(held: bool) -> i32 {
    let mutex = pthread::knix_fixture_thread_state();
    let condition = mutex + rq::CONDITION;
    let alternate = mutex + rq::ALTERNATE_MUTEX;
    let scope = raw::PRIVATE;
    if held && pi::operation(mutex, pi::TRYLOCK) != 0 { return 210; }
    if raw::call(202, 98, condition, scope | 12, 0, 0, mutex, 0) != -22 ||
       raw::call(202, 98, condition, scope | 12, 1, 0xffffffff, mutex, 0) != -22 ||
       rq::move(condition, condition, scope) != -22 || rq::move(condition, mutex, scope, 0, 1) != -11 ||
       rq::wait(condition, condition, scope) != -22 { return 211; }
    pthread::knix_fixture_write_word(mutex + rq::MODE, if held { rq::LOCAL_HELD } else { rq::LOCAL_FREE });
    var other: u64 = 0;
    if !pthread::create(other, mutex) || !rq::queued(condition, scope) { return 212; }
    if raw::futex(condition, scope | raw::REQUEUE, 0, 1, condition) != -22 ||
       rq::move(condition, alternate, scope) != -22 || rq::move(condition, mutex, scope, 0, 1) != -11 { return 213; }
    if rq::move(condition, mutex, scope) != 1 || raw::futex(condition, scope | raw::WAKE, 1) != 0 { return 214; }
    if held && ((pthread::knix_fixture_read_word(mutex) & pi::WAITERS) == 0 ||
                pi::operation(mutex, pi::UNLOCK) != 0) { return 215; }
    var result: u64 = 0;
    if pthread::pthread_join(other, result) != 0 { return 216; }
    if result != 0 { return (217 + result) as i32; }
    return if pthread::knix_fixture_read_word(mutex) == 0 { 0 } else { 221 };
}

fn expired_source(wall: bool) -> bool {
    let mutex = pthread::knix_fixture_thread_state();
    let source = mutex + rq::CONDITION;
    let clock: u64 = if wall { 0 } else { 1 };
    let scope = raw::PRIVATE | (if wall { 256 } else { 0 });
    var time: u64[2] = [0, 0];
    let address = raw::address(bytes_of(time));
    if !rq::deadline_after(clock, 30_000_000, time) { return false; }
    let deadline = time;
    return rq::wait(source, mutex, scope, address) == -110 && raw::call(228, 113, clock, address) == 0 &&
           (time[0] > deadline[0] || (time[0] == deadline[0] && time[1] >= deadline[1])) &&
           rq::move(source, mutex, raw::PRIVATE) == 0 && pthread::knix_fixture_read_word(mutex) == 0;
}

fn interrupted(mode: u32) -> i32 {
    let timeout = mode == rq::TIMEOUT_AFTER;
    if !timeout {
        let flags: i32 = if mode == rq::SIGNAL_AFTER { 0x10000000 } else { 0 };
        let action = SignalAction { handler: rq::knix_fixture_futex_handler(), flags: flags };
        if sigaction(10, action, 0) != 0 { return 222; }
    }
    let mutex = pthread::knix_fixture_thread_state();
    let source = mutex + rq::CONDITION;
    pthread::knix_fixture_write_word(mutex + rq::MODE, mode);
    var other: u64 = 0;
    if !pthread::create(other, mutex) { return 223; }
    var time: u64[2] = [0, 0];
    if !rq::deadline_after(1, if timeout { 150_000_000 } else { 2_000_000_000 }, time) { return 224; }
    let result = rq::wait(source, mutex, raw::PRIVATE, raw::address(bytes_of(time)));
    let owner = pthread::knix_fixture_read_word(mutex + rq::TARGET_OWNER);
    let actual = pthread::knix_fixture_read_word(mutex);
    pthread::knix_fixture_write_word(mutex + rq::DONE, 1);
    raw::futex(mutex + rq::DONE, raw::PRIVATE | raw::WAKE, 1);
    var worker: u64 = 0;
    if pthread::pthread_join(other, worker) != 0 || worker != 0 { return (225 + worker) as i32; }
    if !timeout && rq::knix_fixture_futex_handled() != 1 { return 236; }
    if mode == rq::SIGNAL_BEFORE {
        return if result == 0 && rq::finish_lock(mutex, raw::PRIVATE, false) { 0 } else { 237 };
    }
    if result != (if timeout { -110 } else { -11 }) || owner == 0 || (actual & pi::TID_MASK) != owner { return 238; }
    return if rq::move(source, mutex, raw::PRIVATE) == 0 && pthread::knix_fixture_read_word(mutex) == 0 { 0 } else { 239 };
}

fn owner_exits() -> i32 {
    let mutex = pthread::knix_fixture_thread_state();
    pthread::knix_fixture_write_word(mutex + rq::MODE, rq::OWNER_EXIT);
    var owner: u64 = 0;
    if !pthread::create(owner, mutex) { return 201; }
    var time: u64[2] = [0, 0];
    if !rq::deadline_after(1, 2_000_000_000, time) ||
       rq::wait(mutex + rq::CONDITION, mutex, raw::PRIVATE, raw::address(bytes_of(time))) != 0 { return 202; }
    let word = pthread::knix_fixture_read_word(mutex);
    return if word == (pi::tid() | pi::WAITERS | pi::OWNER_DIED) && pi::operation(mutex, pi::UNLOCK) == 0 {
        0
    } else { 203 };
}

fn shared_child(mutex: u64, index: u64, partial: bool) -> i64 {
    let target = if partial && index == 1 { mutex + rq::ALTERNATE_MUTEX } else { mutex };
    let child = raw::call(56, 220, 17);
    if child == 0 {
        pthread::knix_fixture_write_word(mutex + READY + index * 4, 1);
        let locked = if index == 2 { pi::acquire(target, 0) } else { rq::wait(mutex + rq::CONDITION, target, 0) };
        if locked != 0 || (pthread::knix_fixture_read_word(target) & pi::TID_MASK) != pi::tid() {
            raw::call(231, 94, 1);
            return -1;
        }
        if target == mutex {
            let order = pthread::knix_fixture_read_word(mutex + COUNT) + 1;
            pthread::knix_fixture_write_word(mutex + COUNT, order);
            pthread::knix_fixture_write_word(mutex + RECORD + index * 4, order);
        } else { pthread::knix_fixture_write_word(mutex + RECORD + 4, 42); }
        raw::call(231, 94, if pi::operation(target, pi::UNLOCK, 0, 0) == 0 { 0 } else { 2 });
        return -1;
    }
    return child;
}

fn started(mutex: u64, index: u64) -> bool {
    for _ in 400 {
        if pthread::knix_fixture_read_word(mutex + READY + index * 4) == 1 { return true; }
        rq::delay();
    }
    return false;
}

fn shared_batch(partial: bool, idle: bool) -> i32 {
    let page = raw::call(9, 222, 0, 4096, 3, 0x21, 0xffffffffffffffff);
    if page < 0 { return 240; }
    let mutex = page as u64;
    let source = mutex + rq::CONDITION;
    if !idle && pi::operation(mutex, pi::TRYLOCK, 0, 0) != 0 { return 241; }
    let older = shared_child(mutex, 0, partial);
    if older < 0 || !rq::queued(source, 0) { return 242; }
    let newer = shared_child(mutex, 1, partial);
    if newer < 0 || !started(mutex, 1) { return 243; }
    let direct = if idle { 0 } else { shared_child(mutex, 2, partial) };
    if !idle && (direct < 0 || !rq::queued(mutex, 0)) { return 244; }
    // The readiness word is written immediately before the second condition wait.
    rq::delay(20_000_000);
    let moved = rq::move(source, mutex, 0, 1);
    if moved != (if partial { -22 } else { 2 }) { return 245; }
    if partial && rq::move(source, mutex + rq::ALTERNATE_MUTEX, 0) != 1 { return 246; }
    if raw::futex(source, raw::WAKE, 1) != 0 || (!idle && pi::operation(mutex, pi::UNLOCK, 0, 0) != 0) { return 247; }
    for child in [older, newer, direct] {
        if child == 0 { continue; }
        var status: u32[1] = [0];
        if raw::call(61, 260, child as u64, raw::address(bytes_of(status))) != child || status[0] != 0 { return 248; }
    }
    let first: u32 = if idle { 1 } else { 2 };
    return if pthread::knix_fixture_read_word(mutex + RECORD + 8) == (if idle { 0 } else { 1 }) &&
              pthread::knix_fixture_read_word(mutex + RECORD) == first &&
              pthread::knix_fixture_read_word(mutex + RECORD + 4) == (if partial { 42 } else { first + 1 }) &&
              pthread::knix_fixture_read_word(mutex) == 0 { 0 } else { 249 };
}

export fn knix_fixture_main(argc: i32, argv: const u64[2]&) -> i32 {
    if argc == 1 { return local_handoff(true); }
    var argument: u8[1] = [0];
    pi::knix_fixture_copy_memory(raw::address(argument[..]), argv[1], 1);
    let mode = argument[0];
    if mode == 'f' { return local_handoff(false); }
    if mode == 'c' { return if expired_source(false) && expired_source(true) { 0 } else { 250 }; }
    if mode == 'b' { return interrupted(rq::SIGNAL_BEFORE); }
    if mode == 'a' { return interrupted(rq::SIGNAL_AFTER); }
    if mode == 't' { return interrupted(rq::TIMEOUT_AFTER); }
    if mode == 'o' { return owner_exits(); }
    return shared_batch(mode == 'p', mode == 'i');
}
