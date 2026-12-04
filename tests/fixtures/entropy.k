import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_x86_64.syscall;

let PAGE_SIZE: u64 = 4096;
let GRND_NONBLOCK: u64 = 1;
let GRND_RANDOM: u64 = 2;
let GRND_INSECURE: u64 = 4;

fn getrandom(address: u64, length: u64, flags: u64 = 0) -> i64 {
    return knix_linux_kernel::invoke(knix_linux_kernel::number(318, 278), address, length, flags);
}

export fn knix_fixture_main() -> i32 {
    var bytes: u8[64] = [0; 64];
    let address = knix_linux_kernel::buffer_address(bytes[..]);
    if getrandom(address, 64) != 64 { return 81; }
    var combined: u8 = 0;
    for byte in bytes { combined |= byte; }
    if combined == 0 { return 82; }

    if getrandom(address, 64, GRND_NONBLOCK | GRND_RANDOM) != 64 { return 83; }
    if getrandom(address, 64, GRND_INSECURE) != 64 { return 84; }
    if getrandom(address, 1, GRND_RANDOM | GRND_INSECURE) != knix_abi::ERR_INVAL { return 85; }
    if getrandom(address, 0, 8) != knix_abi::ERR_INVAL { return 86; }
    if getrandom(0, 0) != 0 { return 87; }
    if getrandom(0, 1) != knix_abi::ERR_FAULT { return 88; }

    let length = 2 * PAGE_SIZE;
    let mapped = knix_linux_kernel::invoke(knix_linux_kernel::number(9, 222), 0, length, 3, 0x22, 0xffffffffffffffff);
    if mapped < 0 { return 89; }
    let mapping = mapped as u64;
    if getrandom(mapping, length) != (length as i64) { return 90; }
    if knix_linux_kernel::invoke(knix_linux_kernel::number(10, 226), mapping + PAGE_SIZE, PAGE_SIZE, 0) != 0 { return 91; }
    if getrandom(mapping + PAGE_SIZE - 256, 512) != 256 { return 92; }
    if knix_linux_kernel::invoke(knix_linux_kernel::number(11, 215), mapping, length) != 0 { return 93; }

    let message = "entropy contracts passed\n";
    let output = knix_linux_kernel::buffer_address(message);
    if knix_linux_kernel::invoke(knix_linux_kernel::number(1, 64), 1, output, message.len as u64) != message.len {
        return 94;
    }
    return 42;
}
