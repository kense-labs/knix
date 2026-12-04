import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_x86_64.syscall;
import fixtures from ".";
import fixtures.pthread_api;

export fn knix_fixture_worker(state: u64) -> u64 {
    let ready = knix_pthread::knix_fixture_read_word(state);
    let release = knix_pthread::knix_fixture_read_word(state + 8);
    let marker = state + 16;
    var byte: u8[1] = [0; 1];
    let input = knix_linux_kernel::buffer_address(byte[..]);
    let count = knix_linux_kernel::knix_linux_syscall(knix_abi::SYS_READ as u32, ready, input, 1, 0, 0, 0);
    if count != 1 || byte[..] != "r" || knix_pthread::knix_fixture_read_word(marker) != 1 { return 0; }
    knix_pthread::knix_fixture_write_word(marker, 2);
    let reply = knix_linux_kernel::buffer_address("x");
    return if knix_linux_kernel::invoke(knix_abi::SYS_WRITE as u32, release, reply, 1) == 1 { 31 } else { 0 };
}
