import knix_core from "../../src";
import fixtures from ".";
import fixtures.futex_waitv_calls;

namespace waitv = knix_fixture_waitv;

export fn knix_fixture_worker(state: u64) -> u64 {
    let second = state + 4;
    return if waitv::queued(second, waitv::PRIVATE) &&
              waitv::futex(second, waitv::WAKE | waitv::PRIVATE, 1) == 1 { 0 } else { 1 };
}
