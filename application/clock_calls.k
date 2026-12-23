import os;
import shim.linux_clock;
import shim.linux_x86_64.syscall;

namespace knix_clock_calls;

let TIMESPEC_SIZE: i64 = knix_linux_clock::TIME_BYTES;

fn sample<Monotonic>(clock: u64, monotonic: Monotonic, record: u8[TIMESPEC_SIZE]&) -> i64 {
    let id = clock & 0xffffffff;
    var time: i64 = 0;
    if id == knix_linux_clock::REALTIME || id == 5 { time = time_ns(); }
    else if id == knix_linux_clock::MONOTONIC || id == 4 || id == 6 || id == 7 { time = monotonic(); }
    else { return knix_abi::ERR_INVAL; }
    if time < 0 { return knix_abi::ERR_INVAL; }

    knix_linux_clock::encode_time(record[..], time);
    return 0;
}

fn resolution(clock: u64, record: u8[TIMESPEC_SIZE]&) -> i64 {
    let id = clock & 0xffffffff;
    if id == knix_linux_clock::REALTIME || id == knix_linux_clock::MONOTONIC || id == 4 || id == 7 {
        knix_linux_clock::encode_time(record[..], 1);
        return 0;
    }
    if id == 5 || id == 6 {
        knix_linux_clock::encode_time(record[..], 1000000);
        return 0;
    }
    return knix_abi::ERR_INVAL;
}
