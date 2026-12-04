import shim.elf64;
import shim.linux_stat;

namespace knix_linux_clock;

let REALTIME: u64 = 0;
let MONOTONIC: u64 = 1;
let BOOTTIME: u64 = 7;
let TIMER_ABSTIME: u64 = 1;
let TIME_BYTES: i64 = 16;
let MAX_TIME: i64 = 0x7fffffffffffffff;
let NANOS_PER_SECOND: i64 = 1_000_000_000;
let NANOS_PER_MILLISECOND: i64 = 1_000_000;

fn decode_duration(bytes: const u8[:], microseconds: bool = false) -> i64 {
    let seconds = knix_elf::le64(bytes, 0);
    let fraction = knix_elf::le64(bytes, 8);
    let units: u64 = if microseconds { 1_000_000 } else { NANOS_PER_SECOND as u64 };
    let maximum = MAX_TIME as u64;
    let per_second = NANOS_PER_SECOND as u64;
    if seconds > maximum || fraction >= units { return -1; }
    let nanos = fraction * (per_second / units);
    if seconds > (maximum - nanos) / per_second { return MAX_TIME; }
    return (seconds * per_second + nanos) as i64;
}

fn encode_time(bytes: u8[:], ns: i64, microseconds: bool = false) {
    let fraction = ns % NANOS_PER_SECOND;
    knix_stat::put_field(bytes, 0, (ns / NANOS_PER_SECOND) as u64, 8);
    knix_stat::put_field(bytes, 8, (if microseconds { fraction / 1000 } else { fraction }) as u64, 8);
}

fn ceil_milliseconds(ns: i64) -> i64 {
    let rounded = ((ns as u64) + (NANOS_PER_MILLISECOND as u64) - 1) / (NANOS_PER_MILLISECOND as u64);
    return rounded as i64;
}
