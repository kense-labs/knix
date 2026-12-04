import knix_core from "../../src";
import knix_core.platform.linux_kernel;

namespace knix_futex_interrupt;

let READY: u64 = 0;
let WORD: u64 = 4;
let MAIN_THREAD: u64 = 8;
let SIGUSR1: i32 = 10;
let WAIT_PRIVATE: u64 = 128;
let WAKE_PRIVATE: u64 = 129;

extern fn knix_fixture_copy_memory(target: u64, source: u64, length: u64);

fn futex(address: u64, operation: u64, value: u64, timeout: u64 = 0) -> i64 {
    return knix_linux_kernel::invoke(knix_linux_kernel::number(202, 98), address, operation, value, timeout);
}
