import knix_core from "../../src";
import fixtures from ".";
import fixtures.futex_pi_state;
import fixtures.futex_waitv_calls;
import fixtures.pthread_api;

namespace pi = knix_fixture_pi;
namespace raw = knix_fixture_waitv;
namespace pthread = knix_pthread;

fn owner_death(base: u64) -> u64 {
    if pi::operation(base, pi::TRYLOCK) != 0 { return 7; }
    let node = base + pi::MUTEX_B + 4;
    var list: u64[3] = [node | 1, 0xfffffffffffffff8, 0];
    let header = raw::address(bytes_of(list));
    let next: u64[1] = [header];
    pi::knix_fixture_copy_memory(node, raw::address(bytes_of(next)), 8);
    if raw::call(273, 99, header, 24) != 0 { return 8; }
    pthread::knix_fixture_write_word(base + pi::STARTED, 1);
    for _ in 2000 {
        if (pthread::knix_fixture_read_word(base) & pi::WAITERS) != 0 {
            raw::call(60, 93, 0);
            return 9;
        }
        pi::pause();
    }
    return 10;
}

export fn knix_fixture_worker(at: u64) -> u64 {
    let role = pthread::knix_fixture_read_word(at + pi::ROLE);
    if role == pi::ROLE_DIRECT {
        if pi::operation(at, pi::UNLOCK) != -1 || pi::operation(at, pi::TRYLOCK) != -11 { return 1; }
        if pi::acquire(at) != 0 || (pthread::knix_fixture_read_word(at) & pi::TID_MASK) != pi::tid() { return 2; }
        return if pi::operation(at, pi::UNLOCK) == 0 { 0 } else { 3 };
    }
    return owner_death(at);
}
