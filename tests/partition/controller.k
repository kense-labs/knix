import std;
import os;
import knix_core from "../../src";
import knix_core.adapters.cli;
import knix_core.platform.native;

extern fn knix_partition_init(argc: i32, arguments: u64);
extern fn knix_partition_configure(ram: i32, controller: i32, monotonic: i32);
extern fn knix_test_clock_id() -> i32;

fn descriptor(name: const u8[:]) -> i32 {
    var value: u8[>..] = [];
    if !env(name, value) { return -1; }
    let fd, valid = parse_int(value[..]);
    return if valid && fd >= 0 && fd <= 1024 { fd as i32 } else { -1 };
}

fn main() {
    knix_partition_init(0, 0);
    knix_partition_configure(descriptor("KNIX_TEST_RAM_FD"), descriptor("KNIX_TEST_CONTROLLER_FD"), knix_test_clock_id());
    let read = fn(path: const u8[:], limit: i64, image: u8[>..]&) -> bool {
        return knix_platform::read_image(path, limit, image);
    };
    let fork = fn() -> i32 { return -38; };
    exit(knix_cli::main_cli(knix_platform::knix_native_machine(), read, fork));
}
