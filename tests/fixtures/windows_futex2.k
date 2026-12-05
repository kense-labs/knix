import knix_core from "../../src";
import fixtures from ".";
import fixtures.futex2_calls;
import fixtures.futex_waitv_calls;
import fixtures.pthread_api;

namespace futex2 = knix_fixture_futex2;
namespace raw = knix_fixture_waitv;
namespace pthread = knix_pthread;

struct SignalAction {
    handler: u64 = 0,
    mask: u64[16] = [0; 16],
    flags: i32 = 0,
    pad 4,
    restorer: u64 = 0,
}

extern fn sigaction(signal: i32, action: const SignalAction&, previous: u64) -> i32;
extern fn knix_fixture_copy_memory(target: u64, source: u64, length: u64);
extern fn knix_fixture_futex_handler() -> u64;
extern fn knix_fixture_futex_handled() -> i32;

enum Waiter { Scalar, Vector, Legacy }

fn validate(base: u64) -> bool {
    let past: u64[2] = [0, 1];
    let deadline = raw::address(bytes_of(past));
    let flags = futex2::PRIVATE_WORD;
    if futex2::wake(0, 1, 1, flags) != 0 || futex2::wake(0, 1, 0, raw::SIZE32) != -14 ||
       futex2::wake(base + 1, 1, 0, flags) != -22 || futex2::wake(base, 0, 0, flags) != -22 ||
       futex2::wake(base, 0x100000000, 1, flags) != -22 || futex2::wake(base, 1, 0, raw::PRIVATE) != -22 { return false; }
    if futex2::wait(base, 0x100000000, 1, flags) != -22 || futex2::wait(base, 0, 0x100000000, flags) != -22 ||
       futex2::wait(base, 0, 0, flags, 16, 1) != -14 || futex2::wait(base, 0, 0, flags) != -22 ||
       futex2::wait(base, 0, 1, flags, 16, 99) != -22 || futex2::wait(base, 1, 1, flags, 0, 99) != -11 ||
       futex2::wait(base, 1, 1, flags, deadline) != -11 || futex2::wait(base, 0, 1, flags, deadline) != -110 { return false; }
    var pair: u64[6] = [0, base, flags, 0x100000000, base + 4, flags];
    let entries = raw::address(bytes_of(pair));
    if raw::call(456, 456, entries) != -22 { return false; }
    pair[3] = 0;
    pair[5] = flags | (1 as u64) << 32;
    if raw::call(456, 456, entries) != -22 { return false; }
    pair[5] = flags;
    return raw::call(456, 456, 0) == -22 && raw::call(456, 456, entries, 1) == -22 &&
           raw::call(456, 456, entries, 0, 0xffffffff, 0) == -22 &&
           raw::call(456, 456, entries, 0, 0, 0xffffffff) == -22 && raw::call(456, 456, 16) == -14;
}

fn wait_for_deadline(base: u64, clock: u64) -> bool {
    var time: u64[2] = [0, 0];
    let address = raw::address(bytes_of(time));
    if raw::call(228, 113, clock, address) != 0 { return false; }
    let delay = time[1] + 30_000_000;
    time[0] += delay / 1_000_000_000;
    time[1] = delay % 1_000_000_000;
    let deadline = time;
    return futex2::wait(base, 0, 1, futex2::PRIVATE_WORD, address, clock) == -110 &&
           raw::call(228, 113, clock, address) == 0 &&
           (time[0] > deadline[0] || (time[0] == deadline[0] && time[1] >= deadline[1])) &&
           futex2::wake(base, 1, 1, futex2::PRIVATE_WORD) == 0;
}

fn across_processes(base: u64, waiter: Waiter) -> i32 {
    let target = base + 4;
    let flags = raw::SIZE32;
    let pid = raw::call(56, 220, 17);
    if pid == 0 {
        var result: i64 = 0;
        if waiter == .Vector {
            let entries: u64[6] = [0, base + 8, flags, 0, base, flags];
            result = raw::wait_vector(raw::address(bytes_of(entries)), 2);
        } else if waiter == .Legacy {
            result = raw::call(202, 98, base, 9, 0, 0, 0, futex2::MASK);
        } else { result = futex2::wait(base, 0, futex2::MASK, flags); }
        let success = if waiter == .Vector { result == 1 } else { result == 0 };
        raw::call(231, 94, if success { 42 } else { 1 });
        return 50;
    }
    if pid < 0 || !raw::queued(base) { return 51; }
    if futex2::wake(base, futex2::MASK, 0, flags) != 0 ||
       futex2::requeue(base, target, flags, flags, 1) != -11 { return 52; }
    if futex2::requeue(base, target, flags, flags) != 1 || futex2::wake(base, futex2::MASK, 1, flags) != 0 { return 53; }
    if waiter != .Vector && futex2::wake(target, 1, 1, flags) != 0 { return 54; }
    let woken = if waiter == .Scalar { raw::call(202, 98, target, 10, 1, 0, 0, futex2::MASK) }
                else { futex2::wake(target, futex2::MASK, 0xffffffff, flags) };
    if woken != 1 { return 55; }
    var status: u32[1] = [0];
    return if raw::call(61, 260, pid as u64, raw::address(bytes_of(status))) == pid && status[0] == 42 * 256 &&
              futex2::wake(target, futex2::MASK, 1, flags) == 0 &&
              raw::futex(base + 8, raw::WAKE, 1) == 0 { 0 } else { 56 };
}

fn within_process(mode: i32, legacy: bool = false, absolute: bool = false) -> i32 {
    if mode != 0 {
        let action = SignalAction { handler: knix_fixture_futex_handler(), flags: if mode == 2 || legacy { 0x10000000 } else { 0 } };
        if sigaction(10, action, 0) != 0 { return 61; }
    }
    let base = pthread::knix_fixture_thread_state();
    let flags = futex2::PRIVATE_WORD;
    // The legacy deadline exceeds the controller's launch budget.
    var time: u64[2] = [8, 0];
    let deadline = raw::address(bytes_of(time));
    if !legacy || absolute {
        if raw::call(228, 113, 1, deadline) != 0 { return 62; }
        time[0] += if absolute { 8 } else { 2 };
    }
    pthread::knix_fixture_write_word(base + futex2::MODE, mode as u32);
    var thread: u64 = 0;
    if !pthread::create(thread, base) { return 63; }
    let operation = raw::PRIVATE | (if absolute { 9 } else { 0 });
    let response = if legacy { raw::call(202, 98, base, operation, 0, deadline, 0, futex2::MASK) }
                   else { futex2::wait(base, 0, futex2::MASK, flags, deadline) };
    var worker: u64 = 0;
    if pthread::pthread_join(thread, worker) != 0 || worker != 0 { return (64 + worker) as i32; }
    if response != (if mode == 1 { -4 } else { 0 }) { return 70; }
    if mode != 0 && knix_fixture_futex_handled() != 1 { return 71; }
    return if futex2::wake(base, futex2::MASK, 1, flags) == 0 &&
              futex2::wake(base + futex2::TARGET, futex2::MASK, 1, flags) == 0 { 0 } else { 72 };
}

fn wake_count(base: u64, command: u64, count: u64) -> i32 {
    var other: u64 = 0;
    if !pthread::create(other, base) || !raw::queued(base, raw::PRIVATE) { return 73; }
    let strict = futex2::wake(base, futex2::MASK, 0, futex2::PRIVATE_WORD);
    let mismatch = raw::call(202, 98, base, raw::PRIVATE | 10, count, 0, 0, 1);
    let matching = raw::call(202, 98, base, raw::PRIVATE | command, count, 0, 0, futex2::MASK);
    let remaining = raw::futex(base, raw::PRIVATE | raw::WAKE, 1);
    var result: u64 = 0;
    if pthread::pthread_join(other, result) != 0 || result != 0 { return 74; }
    if strict != 0 { return 75; }
    if mismatch != 0 { return 76; }
    if matching != 1 { return 77; }
    return if remaining == 0 { 0 } else { 78 };
}

fn wake_counts() -> i32 {
    let base = pthread::knix_fixture_thread_state();
    pthread::knix_fixture_write_word(base + futex2::MODE, futex2::WAIT_FOR_WAKE_COUNT);
    let counts: u64[4] = [0, 0xffffffff, 0x80000000, 0x100000000];
    for count in counts {
        let wake = wake_count(base, raw::WAKE, count);
        if wake != 0 { return wake; }
        let bitset = wake_count(base, 10, count);
        if bitset != 0 { return bitset; }
    }
    return 0;
}

export fn knix_fixture_main(argc: i32, argv: const u64[2]&) -> i32 {
    if argc > 1 {
        var argument: u8[1] = [0];
        knix_fixture_copy_memory(raw::address(argument[..]), argv[1], 1);
        let mode = argument[0];
        if mode == 'w' { return wake_counts(); }
        if mode == 'f' {
            let base = pthread::knix_fixture_thread_state();
            return if futex2::requeue(base, base + futex2::TARGET, futex2::PRIVATE_WORD, raw::SIZE32) == -22 { 0 } else { 43 };
        }
        if mode == 'l' || mode == 'a' { return within_process(1, true, mode == 'a'); }
        return within_process(if mode == 'r' { 2 } else if mode == 'i' { 1 } else { 0 });
    }
    let page = raw::call(9, 222, 0, 4096, 3, 0x21, 0xffffffffffffffff);
    if page < 0 { return 44; }
    let base = page as u64;
    if !validate(base) { return 45; }
    if !wait_for_deadline(base, 0) || !wait_for_deadline(base, 1) { return 46; }
    let scalar = across_processes(base, .Scalar);
    if scalar != 0 { return scalar; }
    let vector = across_processes(base, .Vector);
    return if vector == 0 { across_processes(base, .Legacy) } else { vector };
}
