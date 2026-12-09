import knix_core from "../../src";
import fair_scheduling_calls;
import futex_waitv_calls;

namespace raw = knix_fixture_waitv;
namespace fair = knix_fixture_fair;

export fn knix_fixture_worker(state: u64) -> u64 {
    while fair::read(state) == 0 { raw::futex(state, raw::PRIVATE, 0); }
    var observed: u32[4] = [0; 4];
    let buffer = raw::address(bytes_of(observed));
    if raw::call(115, 158, 4, buffer) != 4 || observed[0] != 12 || observed[1] != 48 || observed[2] != 700 || observed[3] != 700 {
        return 1;
    }
    return if raw::call(107, 175) == 0 && raw::call(108, 177) == 41 { 0 } else { 2 };
}
