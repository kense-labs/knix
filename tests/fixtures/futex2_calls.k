import futex_waitv_calls;

namespace knix_fixture_futex2;
namespace raw = knix_fixture_waitv;

let PRIVATE_WORD: u64 = raw::SIZE32 | raw::PRIVATE;
let MASK: u64 = 2;
let TARGET: u64 = 4;
let MODE: u64 = 8;
let WAIT_FOR_WAKE_COUNT: u32 = 3;

fn wait(address: u64, value: u64, mask: u64, flags: u64, timeout: u64 = 0, clock: u64 = 1) -> i64 {
    return raw::call(455, 455, address, value, mask, flags, timeout, clock);
}

fn wake(address: u64, mask: u64, limit: u64, flags: u64) -> i64 {
    return raw::call(454, 454, address, mask, limit, flags);
}

fn requeue(source: u64, target: u64, source_flags: u64, target_flags: u64, value: u64 = 0) -> i64 {
    let entries: u64[6] = [value, source, source_flags, 1234, target, target_flags];
    return raw::call(456, 456, raw::address(bytes_of(entries)), 0, 0, 1);
}
