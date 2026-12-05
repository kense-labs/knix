import knix_core from "../../src";
import fixtures from ".";
import fixtures.fair_scheduling_calls;
import fixtures.futex_waitv_calls;

namespace fair = knix_fixture_fair;
namespace raw = knix_fixture_waitv;

export fn knix_fixture_worker(state: u64) -> u64 {
    if state == 0 { return if raw::call(145, 120) == 0 { 0 } else { 1 }; }
    fair::store(state + 16, raw::call(186, 178) as u32);
    fair::store(state + fair::READY, 1);
    raw::futex(state + fair::READY, raw::PRIVATE | raw::WAKE, 1);
    while fair::read(state + fair::START) == 0 { raw::futex(state + fair::START, raw::PRIVATE, 0); }
    if raw::call(145, 120) != 6 { return 2; }
    fair::store(state + fair::WORK, 1);
    while fair::read(state + fair::STOP) == 0 {}
    return 0;
}
