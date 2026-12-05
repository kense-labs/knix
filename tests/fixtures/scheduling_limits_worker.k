import knix_core from "../../src";
import fixtures from ".";
import fixtures.fair_scheduling_calls;
import fixtures.futex_waitv_calls;

namespace fair = knix_fixture_fair;
namespace raw = knix_fixture_waitv;

export fn knix_fixture_worker(state: u64) -> u64 {
    let mode = fair::read(state + fair::START);
    if mode != 0 {
        if raw::call(145, 120) != mode { return 1; }
        fair::store(state + fair::STOP, 1);
        return 0;
    }
    let tid = raw::call(186, 178) as u64;
    let requested: u64[2] = [22, 29];
    var old: u64[2] = [0, 0];
    let result = raw::call(302, 261, tid, 14, raw::address(bytes_of(requested)), raw::address(bytes_of(old)));
    return if result == 0 && old[0] == 1 && old[1] == 40 { 0 } else { 2 };
}
