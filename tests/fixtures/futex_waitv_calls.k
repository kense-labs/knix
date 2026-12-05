import knix_core.platform.linux_kernel;

namespace knix_fixture_waitv;

let SIZE32: u64 = 2;
let PRIVATE: u64 = 128;
let WAKE: u64 = 1;
let REQUEUE: u64 = 3;

fn address(bytes: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(bytes); }

fn call(x86: u32, arm: u32, a: u64 = 0, b: u64 = 0, c: u64 = 0, d: u64 = 0, e: u64 = 0, f: u64 = 0) -> i64 {
    return knix_linux_kernel::invoke(knix_linux_kernel::number(x86, arm), a, b, c, d, e, f);
}

fn wait_vector(records: u64, count: u64, flags: u64 = 0, timeout: u64 = 0, clock: u64 = 1) -> i64 {
    return call(449, 449, records, count, flags, timeout, clock);
}

fn futex(word: u64, operation: u64, wakes: u64, moves: u64 = 0, target: u64 = 0) -> i64 {
    return call(202, 98, word, operation, wakes, moves, target);
}

fn queued(word: u64, private: u64 = 0, expected_count: i64 = 1) -> bool {
    for _ in 400 {
        let count = futex(word, REQUEUE | private, 0, 2, word);
        if count == expected_count { return true; }
        if count != 0 { return false; }
        let interval: u64[2] = [0, 2_000_000];
        call(35, 101, address(bytes_of(interval)));
    }
    return false;
}
