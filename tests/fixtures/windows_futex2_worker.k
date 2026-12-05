import knix_core from "../../src";
import fixtures from ".";
import fixtures.futex2_calls;
import fixtures.futex_waitv_calls;
import fixtures.pthread_api;

namespace futex2 = knix_fixture_futex2;
namespace raw = knix_fixture_waitv;
namespace pthread = knix_pthread;

export fn knix_fixture_worker(base: u64) -> u64 {
    let mode = pthread::knix_fixture_read_word(base + futex2::MODE);
    if mode == futex2::WAIT_FOR_WAKE_COUNT {
        return if raw::call(202, 98, base, raw::PRIVATE | 9, 0, 0, 0, futex2::MASK) == 0 { 0 } else { 6 };
    }
    let target = base + futex2::TARGET;
    let private = futex2::PRIVATE_WORD;
    if !raw::queued(base, raw::PRIVATE) || futex2::requeue(base, target, private, private) != 1 { return 1; }
    if mode == 0 {
        if futex2::wake(target, futex2::MASK, 1, raw::SIZE32) != 0 { return 2; }
        return if futex2::wake(target, futex2::MASK, 1, private) == 1 { 0 } else { 3 };
    }
    let pid = raw::call(39, 172) as u64;
    if raw::call(234, 131, pid, pid, 10) != 0 { return 4; }
    if mode == 2 {
        // Signal restart registers the original private key again.
        if !raw::queued(base, raw::PRIVATE) || futex2::wake(target, futex2::MASK, 1, private) != 0 ||
           futex2::wake(base, futex2::MASK, 1, private) != 1 { return 5; }
    }
    return 0;
}
