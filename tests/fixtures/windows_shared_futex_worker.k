import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_x86_64.syscall;
import fixtures from ".";
import fixtures.pthread_api;

export fn knix_fixture_worker(mapped: u64) -> u64 {
    let timeout: u64[2] = [0, 750000000];
    let deadline = knix_linux_kernel::buffer_address(bytes_of(timeout));
    knix_pthread::knix_fixture_write_word(knix_pthread::knix_fixture_thread_state(), 1);
    let result = knix_linux_kernel::knix_linux_syscall(knix_abi::SYS_FUTEX as u32, mapped, 0, 0, deadline, 0, 0);
    return if result == 0 { 71 } else { 0 };
}
