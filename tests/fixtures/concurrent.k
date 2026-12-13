import knix_core from "../../src";
import knix_core.shim.linux_x86_64.syscall;
import fixtures from ".";
import fixtures.linux_regression_abi;

namespace abi = knix_regression_abi;

fn open(path: const u8[:], flags: u64) -> i64 {
    return abi::call(knix_abi::SYS_OPENAT, abi::CWD, abi::address(path), flags, 0x180);
}

fn close(fd: i64) -> i64 { return abi::call(knix_abi::SYS_CLOSE, fd as u64); }

export fn knix_fixture_main() -> i32 {
    let input = open("/input\0", 0);
    var token: u8[32] = [0; 32];
    let buffer = abi::address(token[..]);
    if input < 0 || abi::call(knix_abi::SYS_READ, input as u64, buffer, 32) != 32 ||
       close(input) != 0 { return 10; }
    let ready = open("ready\0", 0xc1);
    if ready < 0 || close(ready) != 0 { return 11; }
    let delay: u64[2] = [0, 50000000];
    for _ in 1200 {
        let go = open("go\0", 0);
        if go >= 0 {
            if close(go) != 0 { return 12; }
            let out = open("result\0", 0xc1);
            if out < 0 || abi::call(knix_abi::SYS_WRITE, out as u64, buffer, 32) != 32 ||
               close(out) != 0 { return 13; }
            return if abi::call(knix_abi::SYS_WRITE, 1, buffer, 32) == 32 { 42 } else { 14 };
        }
        if go != knix_abi::ERR_NOENT ||
           abi::call(knix_abi::SYS_NANOSLEEP, abi::address(bytes_of(delay))) != 0 { return 15; }
    }
    return 16;
}
