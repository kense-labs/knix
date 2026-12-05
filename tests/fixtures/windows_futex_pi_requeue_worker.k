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

export fn knix_fixture_worker(mutex: u64) -> u64 {
    let mode = pthread::knix_fixture_read_word(mutex + rq::MODE);
    let source = mutex + rq::CONDITION;
    let scope = raw::PRIVATE;
    if mode == rq::LOCAL_HELD || mode == rq::LOCAL_FREE {
        var time: u64[2] = [0, 0];
        if !rq::deadline_after(1, 2_000_000_000, time) { return 1; }
        if rq::wait(source, mutex, scope, raw::address(bytes_of(time))) != 0 { return 2; }
        return if rq::finish_lock(mutex, scope, mode == rq::LOCAL_HELD) { 0 } else { 3 };
    }
    if mode == rq::SIGNAL_BEFORE {
        let pid = raw::call(39, 172) as u64;
        if !rq::queued(source, scope) || raw::call(234, 131, pid, pid, rq::SIGUSR1) != 0 { return 4; }
        for _ in 400 {
            if rq::knix_fixture_futex_handled() != 0 {
                return if rq::queued(source, scope) && rq::move(source, mutex, scope) == 1 { 0 } else { 5 };
            }
            rq::delay();
        }
        return 6;
    }

    if pi::operation(mutex, pi::TRYLOCK) != 0 || !rq::queued(source, scope) || rq::move(source, mutex, scope) != 1 {
        return 7;
    }
    pthread::knix_fixture_write_word(mutex + rq::TARGET_OWNER, pi::tid());
    if mode == rq::OWNER_EXIT {
        raw::call(60, 93, 0);
        return 11;
    }
    if mode == rq::SIGNAL_AFTER {
        let pid = raw::call(39, 172) as u64;
        if raw::call(234, 131, pid, pid, rq::SIGUSR1) != 0 { return 8; }
    }
    let delay: u64[2] = [2, 0];
    let done = mutex + rq::DONE;
    let waited = raw::futex(done, scope, 0, raw::address(bytes_of(delay)));
    if (waited != 0 && waited != -11) || pthread::knix_fixture_read_word(done) != 1 { return 10; }
    return if pi::operation(mutex, pi::UNLOCK) == 0 { 0 } else { 9 };
}
