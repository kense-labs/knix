import knix_core from "../../src";
import futex_waitv_calls;
import pthread_api;
import knix_core.shim.linux_clock;
import knix_core.shim.linux_scheduling;

namespace knix_fixture_fair;
namespace raw = knix_fixture_waitv;
namespace abi = knix_sched_abi;

let READY: u64 = 0;
let START: u64 = 4;
let STOP: u64 = 8;
let WORK: u64 = 12;

fn set_attributes(policy: u64, nice: i32, slice: u64, flags: u64 = 0) -> i64 {
    var data: u8[abi::ATTR_BYTES] = [0; abi::ATTR_BYTES];
    abi::encode_attributes(data[..], abi::ATTR_BYTES, abi::Attributes { policy: policy, flags: flags, nice: nice, runtime: slice });
    return raw::call(314, 274, 0, raw::address(data[..]));
}

fn read_attributes() -> abi::Attributes, i64 {
    var data: u8[abi::ATTR_BYTES] = [0; abi::ATTR_BYTES];
    let status = raw::call(315, 275, 0, raw::address(data[..]), abi::ATTR_BYTES as u64);
    return abi::decode_attributes(data[..]), status;
}

fn get_nice(which: u64 = 0, who: u64 = 0) -> i64 { return raw::call(140, 141, which, who); }

fn set_nice(value: i32, which: u64 = 0, who: u64 = 0) -> i64 {
    return raw::call(141, 140, which, who, value as! u32);
}

fn milliseconds() -> i64 {
    var data: u8[16] = [0; 16];
    if raw::call(228, 113, 1, raw::address(data[..])) != 0 { return -1; }
    return knix_linux_clock::decode_duration(data[..]) / 1_000_000;
}

fn read(address: u64) -> u32 { return knix_pthread::knix_fixture_read_word(address); }
fn store(address: u64, value: u32) { knix_pthread::knix_fixture_write_word(address, value); }

fn work(state: u64, until: i64 = 0) -> u32 {
    var count: u32 = 0;
    var sample = state;
    while read(state + STOP) == 0 {
        for _ in 4096 {
            sample ^= sample << 7;
            sample ^= sample >> 9;
        }
        count += 1;
        if (count & 31) == 0 {
            let now = milliseconds();
            if until != 0 && now >= until { break; }
        }
    }
    return count - (if sample == 0 { 1 } else { 0 });
}
