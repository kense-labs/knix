import knix_core from "../../src";
import knix_core.shim.linux_x86_64.syscall;
import fixtures from "../fixtures";
import fixtures.linux_regression_abi;

namespace abi = knix_regression_abi;

extern fn knix_fixture_compare(argument: u64, expected: const u8&) -> i32;
extern fn knix_writev_tail() -> u64;

export fn knix_fixture_main(argc: i32, argv: const u64[2]&) -> i32 {
    if argc != 2 { return 1; }
    var count: u64 = 1;
    if knix_fixture_compare(argv[1], "1024\0"[0]) == 0 { count = 1024; }
    else if knix_fixture_compare(argv[1], "8\0"[0]) == 0 { count = 8; }
    else if knix_fixture_compare(argv[1], "1\0"[0]) != 0 { return 2; }
    let start = knix_writev_tail() - count * 16;
    for i in 512 {
        if abi::call(knix_abi::SYS_WRITEV, 1, start, count) != 1 { return 3; }
    }
    return 42;
}
