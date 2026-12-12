import knix_core from "../../src";
import knix_core.shim.linux_x86_64.syscall;
import fixtures from ".";
import fixtures.linux_regression_abi;

namespace abi = knix_regression_abi;

// The same guest checks hello, snapshot access, writeback and deadline expiry.
export fn knix_fixture_main() -> i32 {
    let greeting = "hello from knix\n";
    if abi::call(knix_abi::SYS_WRITE, 1, abi::address(greeting), greeting.len as u64) != greeting.len { return 10; }
    let input = abi::call(knix_abi::SYS_OPENAT, abi::CWD, abi::address("/input\0"), 0);
    if input == knix_abi::ERR_NOENT { return 42; }
    if input < 0 { return 11; }
    var data: u8[4] = [0; 4];
    if abi::call(knix_abi::SYS_READ, input as u64, abi::address(data[..]), 4) != 4 { return 12; }
    if abi::call(knix_abi::SYS_CLOSE, input as u64) != 0 { return 13; }
    if data[0] == 119 && data[1] == 97 && data[2] == 105 && data[3] == 116 {
        let delay: u64[2] = [5, 0];
        abi::call(knix_abi::SYS_NANOSLEEP, abi::address(bytes_of(delay)));
        return 14;
    }
    if data[0] != 107 || data[1] != 110 || data[2] != 105 || data[3] != 120 { return 15; }
    let out = abi::call(knix_abi::SYS_OPENAT, abi::CWD, abi::address("/work/result\0"), 0xc1, 0x180);
    if out < 0 { return 16; }
    if abi::call(knix_abi::SYS_WRITE, out as u64, abi::address(data[..]), 4) != 4 { return 17; }
    return if abi::call(knix_abi::SYS_CLOSE, out as u64) == 0 { 0 } else { 18 };
}
