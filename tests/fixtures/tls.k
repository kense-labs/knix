import knix_core from "../../src";
import knix_core.platform.linux_kernel;

extern fn knix_fixture_tls_value() -> i32;
extern fn knix_fixture_tls_zeroed() -> i32;
extern fn knix_fixture_tls_write(value: i32);

export fn knix_fixture_main() -> i32 {
    let getpid = knix_linux_kernel::number(39, 172);
    let value = knix_fixture_tls_value();
    if value != 7 || knix_fixture_tls_zeroed() != 0 || knix_linux_kernel::invoke(getpid, 0) < 1 {
        return 98;
    }
    knix_fixture_tls_write(value + 35);
    let message = "static ELF with TLS passed\n";
    let write = knix_linux_kernel::number(1, 64);
    if knix_linux_kernel::invoke(write, 1, knix_linux_kernel::buffer_address(message), message.len as u64) != message.len {
        return 99;
    }
    return knix_fixture_tls_value();
}
