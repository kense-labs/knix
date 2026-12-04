import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_x86_64.syscall;

export fn knix_fixture_main() -> i32 {
    let getcwd = knix_abi::SYS_GETCWD as u32;
    var path: u8[3] = [7; 3];
    let address = knix_linux_kernel::buffer_address(path[..]);
    if knix_linux_kernel::invoke(getcwd, address, 1) != knix_abi::ERR_RANGE || path[0] != 7 { return 81; }
    if knix_linux_kernel::invoke(getcwd, 0, 2) != knix_abi::ERR_FAULT { return 82; }
    if knix_linux_kernel::invoke(getcwd, address, 3) != 2 || path[..2] != "/\0" || path[2] != 7 { return 83; }
    if knix_linux_kernel::invoke(knix_abi::SYS_WRITE as u32, 1, address, 1) != 1 { return 84; }
    return 42;
}
