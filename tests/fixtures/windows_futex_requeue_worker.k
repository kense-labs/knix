import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_x86_64.syscall;

export fn knix_fixture_worker(address: u64) -> u64 {
    let timeout: u64[2] = [3, 0];
    let pointer = knix_linux_kernel::buffer_address(bytes_of(timeout));
    let result = knix_linux_kernel::knix_linux_syscall(knix_abi::SYS_FUTEX as u32, address, 128, 0, pointer, 0, 0);
    return if result == 0 { 42 } else { 1 };
}
