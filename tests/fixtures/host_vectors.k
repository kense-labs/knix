import knix_core from "../../src";
import knix_core.shim.linux_x86_64.syscall;
import fixtures from ".";
import fixtures.linux_regression_abi;

namespace abi = knix_regression_abi;
extern fn knix_fixture_compare(actual: u64, expected: const u8&) -> i32;

fn same(arg: u64, text: const u8[:]) -> bool {
    return knix_fixture_compare(arg, text[0]) == 0;
}

export fn knix_fixture_main(argc: i32, argv: const u64[3]&) -> i32 {
    if argc != 3 { return 1; }
    let writing = same(argv[1], "write\0") || same(argv[1], "pwrite\0");
    let positional = same(argv[1], "pread\0") || same(argv[1], "pwrite\0");
    if !writing && !positional && !same(argv[1], "read\0") { return 2; }
    let file = abi::call(knix_abi::SYS_OPENAT, abi::CWD, abi::address("data\0"), 2);
    if file < 0 { return 3; }
    let fd = file as u64;
    var data: u8[2] = [65, 66];
    let ptr = abi::address(data[..]);
    var table: u64[4] = [ptr, 1, ptr + 1, 1];
    let address = abi::address(bytes_of(table));
    var expected: i64 = 2;
    if same(argv[2], "late\0") {
        table[2] = 0;
        table[3] = 0x8000000000000000;
        expected = knix_abi::ERR_INVAL;
    } else if same(argv[2], "first\0") {
        table[0] = 0;
        table[1] = 0x8000000000000000;
        expected = knix_abi::ERR_INVAL;
    } else if same(argv[2], "alias\0") && !writing {
        // Reading the first eight zero bytes overwrites the second length.
        table[0] = address + 24;
        table[1] = 8;
        expected = 9;
    } else if !same(argv[2], "valid\0") { return 4; }
    let op = if positional { if writing { knix_abi::SYS_PWRITEV } else { knix_abi::SYS_PREADV } }
             else if writing { knix_abi::SYS_WRITEV } else { knix_abi::SYS_READV };
    let rc = abi::call(op, fd, address, 2);
    let pos = abi::call(knix_abi::SYS_LSEEK, fd, 0, 1);
    if abi::call(knix_abi::SYS_CLOSE, fd) != 0 { return 5; }
    if rc != expected { return if rc == 1 { 11 } else if rc == knix_abi::ERR_FAULT { 12 } else { 13 }; }
    if pos != (if expected < 0 || positional { 0 } else { expected }) { return 14; }
    if writing || expected < 0 {
        if data[0] != 65 || data[1] != 66 { return 15; }
    } else if expected == 9 {
        if data[0] != 65 || data[1] != 90 || table[3] != 0 { return 16; }
    } else if data[0] != 0 || data[1] != 0 { return 17; }
    return 42;
}
