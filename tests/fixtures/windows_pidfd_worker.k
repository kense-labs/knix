import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_x86_64.syscall;
import fixtures from ".";
import fixtures.pthread_api;

fn call(operation: u64, a: u64 = 0, b: u64 = 0, c: u64 = 0, d: u64 = 0) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(operation as u32, a, b, c, d, 0, 0);
}

export fn knix_fixture_worker(state: u64) -> u64 {
    let tid = call(knix_abi::SYS_GETTID);
    knix_pthread::knix_fixture_write_word(state, tid as u32);
    let mask: u64[1] = [1 << 34];
    let fd = call(knix_abi::SYS_SIGNALFD4, 0xffffffffffffffff, knix_linux_kernel::buffer_address(bytes_of(mask)), 8);
    if fd < 0 { return 1; }
    var record: u32[32] = [0; 32];
    let read = call(knix_abi::SYS_READ, fd as u64, knix_linux_kernel::buffer_address(bytes_of(record)), 128);
    let closed = call(knix_abi::SYS_CLOSE, fd as u64);
    return if read == 128 && record[0] == 35 && record[2] == 0xfffffffa && closed == 0 { 0 } else { 2 };
}
