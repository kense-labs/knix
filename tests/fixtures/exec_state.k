import knix_core from "../../src";
import knix_core.platform.linux_kernel;

namespace knix_exec_fixture;

let PATH: const u8[:] = "/target\0";
let ARENA: u64 = 0x500003fff000;
let SIGNAL_MASK: u64 = 0xa00;

fn call(number: u64, first: u64, second: u64 = 0, third: u64 = 0, fourth: u64 = 0) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(number as u32, first, second, third, fourth, 0, 0);
}

fn address(bytes: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(bytes); }

extern fn knix_fixture_compare(argument: u64, expected: const u8&) -> i32;
