import knix_core from "../../src";
import fair_scheduling_calls;
import futex_waitv_calls;
import pthread_api;

namespace raw = knix_fixture_waitv;
namespace fair = knix_fixture_fair;

let NEVER: u64 = 0xffffffff;

fn identities(user: bool, real: u32, effective: u32, saved: u32) -> bool {
    var values: u32[3] = [0xffffffff; 3];
    let address = raw::address(bytes_of(values));
    return raw::call(if user { 118 } else { 120 }, if user { 148 } else { 150 }, address, address + 4, address + 8) == 0 &&
           values[0] == real && values[1] == effective && values[2] == saved;
}

fn group_lifecycle() -> i32 {
    let groups: u32[4] = [700, 48, 700, 12];
    if raw::call(116, 159, 4, raw::address(bytes_of(groups))) != 0 || raw::call(115, 158, 0) != 4 { return 51; }
    var observed: u32[4] = [0; 4];
    let buffer = raw::address(bytes_of(observed));
    if raw::call(115, 158, 3, buffer) != -22 || raw::call(115, 158, 4, 0) != -14 ||
       raw::call(115, 158, 4, buffer) != 4 || observed[0] != 12 || observed[1] != 48 || observed[2] != 700 || observed[3] != 700 {
        return 52;
    }
    let invalid: u32[2] = [101, 0xffffffff];
    if raw::call(116, 159, 2, raw::address(bytes_of(invalid))) != -22 || raw::call(116, 159, 4, 0) != -14 ||
       raw::call(116, 159, 65537, buffer) != -22 || raw::call(115, 158, 0) != 4 { return 53; }

    var gate: u32[1] = [0];
    let state = raw::address(bytes_of(gate));
    var thread: u64 = 0;
    if !knix_pthread::create(thread, state) { return 54; }
    if raw::call(116, 159, 0, 0) != 0 || raw::call(115, 158, 0) != 0 { return 55; }
    fair::store(state, 1);
    raw::futex(state, raw::PRIVATE | raw::WAKE, 1);
    var result: u64 = 1;
    return if knix_pthread::pthread_join(thread, result) == 0 && result == 0 { 0 } else { 56 };
}

fn group_limit() -> i32 {
    let mapping = raw::call(9, 222, 0, 65536 * 4, 3, 0x22, 0xffffffffffffffff);
    if mapping < 0 { return 57; }
    let buffer = mapping as u64;
    let last = buffer + 65535 * 4;
    fair::store(buffer, 700);
    fair::store(last, 8);
    if raw::call(116, 159, 65536, buffer) != 0 || raw::call(115, 158, 0) != 65536 { return 57; }
    if raw::call(115, 158, 65536, buffer) != 65536 || fair::read(buffer) != 0 || fair::read(last) != 700 ||
       fair::read(last - 4) != 8 { return 58; }
    return if raw::call(116, 159, 0, 0) == 0 && raw::call(11, 215, buffer, 65536 * 4) == 0 { 0 } else { 59 };
}

export fn knix_fixture_main() -> i32 {
    if !identities(true, 0, 0, 0) || !identities(false, 41, 41, 41) { return 60; }
    let group_status = group_lifecycle();
    if group_status != 0 { return group_status; }
    let max_status = group_limit();
    if max_status != 0 { return max_status; }
    if raw::call(119, 149, 41, 79, 83) != 0 || !identities(false, 41, 79, 83) ||
       raw::call(123, 152, NEVER) != 79 || raw::call(123, 152, 770) != 79 || raw::call(123, 152, NEVER) != 770 { return 61; }
    if raw::call(122, 151, 99) != 0 || raw::call(117, 147, NEVER, NEVER, NEVER) != 0 ||
       raw::call(122, 151, NEVER) != 99 || raw::call(117, 147, NEVER, 1001, NEVER) != 0 ||
       raw::call(122, 151, NEVER) != 1001 || !identities(true, 0, 1001, 0) { return 62; }
    if raw::call(116, 159, 0) != -1 || raw::call(105, 146, 3242) != -1 ||
       raw::call(122, 151, 3242) != 1001 || raw::call(122, 151, NEVER) != 1001 ||
       raw::call(105, 146, 0) != 0 || !identities(true, 0, 0, 0) { return 63; }
    if raw::call(106, 144, 41) != 0 || !identities(false, 41, 41, 41) || raw::call(105, 146, NEVER) != -22 { return 64; }
    if raw::call(113, 145, 4242, 4243) != 0 || !identities(true, 4242, 4243, 4243) ||
       raw::call(105, 146, 0) != -1 || raw::call(117, 147, NEVER, 4242, NEVER) != 0 ||
       !identities(true, 4242, 4242, 4243) || raw::call(114, 143, 0, 0) != -1 { return 65; }
    return 0;
}
