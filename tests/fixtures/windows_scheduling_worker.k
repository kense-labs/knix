import knix_core from "../../src";
import fixtures from ".";
import fixtures.futex_waitv_calls;

namespace raw = knix_fixture_waitv;

export fn knix_fixture_worker(_argument: u64) -> u64 {
    var priority: u32[1] = [0xffffffff];
    return if raw::call(145, 120) == 0 && raw::call(143, 121, 0, raw::address(bytes_of(priority))) == 0 &&
              priority[0] == 0 { 0 } else { 1 };
}
