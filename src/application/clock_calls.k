import os;
import shim.linux_stat;
import shim.linux_x86_64.syscall;

namespace knix_clock_calls;

let CLOCK_REALTIME: u64 = 0;
let CLOCK_MONOTONIC: u64 = 1;
let TIMESPEC_SIZE: i64 = 16;
let NANOS_PER_SECOND: i64 = 1_000_000_000;

fn sample<Monotonic>(clock: u64, monotonic: Monotonic, record: u8[TIMESPEC_SIZE]&) -> i64 {
    let id = clock & 0xffffffff;
    var time: i64 = 0;
    if id == CLOCK_REALTIME { time = time_ns(); }
    else if id == CLOCK_MONOTONIC { time = monotonic(); }
    else { return knix_abi::ERR_INVAL; }
    if time < 0 { return knix_abi::ERR_INVAL; }

    knix_stat::put_field(record[..], 0, (time / NANOS_PER_SECOND) as u64, 8);
    knix_stat::put_field(record[..], 8, (time % NANOS_PER_SECOND) as u64, 8);
    return 0;
}
