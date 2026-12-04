import knix_core from "../../src";
import knix_core.platform.linux_kernel;

namespace knix_pipe_fixture;

let MODE: u64 = 0;
let READER: u64 = 4;
let WRITER: u64 = 8;
let STARTED: u64 = 12;
let VECTORS: u64 = 16;
let BLOCK: i64 = 4096;
let FIRST: i64 = 49152;
let SECOND: i64 = 32768;

let REUSE: u32 = 0;
let EOF: u32 = 1;
let VECTOR: u32 = 2;
let INTERRUPT: u32 = 3;
let RESTART: u32 = 4;
let BROKEN: u32 = 5;

fn call(number: u64, first: u64, second: u64 = 0, third: u64 = 0, fourth: u64 = 0) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(number as u32, first, second, third, fourth, 0, 0);
}

fn address(bytes: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(bytes); }

extern fn knix_fixture_copy_memory(target: u64, source: u64, length: u64);
extern fn knix_fixture_pipe_handler() -> u64;
extern fn knix_fixture_pipe_handled() -> i32;
extern fn knix_fixture_pipe_payload() -> u64;
