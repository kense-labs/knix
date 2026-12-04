import knix_core from "../../src";
import knix_core.platform.linux_kernel;

let REALTIME: i32 = 0;
let MONOTONIC: i32 = 1;
let EINVAL: i32 = 22;
let EFAULT: i64 = -14;

extern fn clock_gettime(clock: i32, result: i64&) -> i32;
extern fn knix_fixture_errno() -> i32;

fn valid_time(value: const i64[2]&) -> bool {
    return value[0] >= 0 && value[1] >= 0 && value[1] < 1000000000;
}

export fn knix_fixture_main() -> i32 {
    var realtime: i64[2] = [0; 2];
    var first: i64[2] = [0; 2];
    var second: i64[2] = [0; 2];
    if clock_gettime(REALTIME, realtime[0]) != 0 || !valid_time(realtime) { return 81; }
    if clock_gettime(MONOTONIC, first[0]) != 0 || !valid_time(first) { return 82; }
    if clock_gettime(MONOTONIC, second[0]) != 0 || !valid_time(second) { return 83; }
    if second[0] < first[0] || (second[0] == first[0] && second[1] < first[1]) { return 84; }
    if clock_gettime(0x7fffffff, second[0]) != -1 || knix_fixture_errno() != EINVAL { return 85; }
    let raw_clock = knix_linux_kernel::number(228, 113);
    if knix_linux_kernel::invoke(raw_clock, MONOTONIC as u64, 0) != EFAULT { return 86; }

    let message = "clock contracts passed\n";
    let write = knix_linux_kernel::number(1, 64);
    let address = knix_linux_kernel::buffer_address(message);
    return if knix_linux_kernel::invoke(write, 1, address, message.len as u64) == message.len { 42 } else { 87 };
}
