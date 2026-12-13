import knix_core from "../../src";
import knix_core.shim.linux_x86_64.syscall;
import fixtures from "../fixtures";
import fixtures.linux_regression_abi;

namespace abi = knix_regression_abi;

extern fn knix_fixture_last_span(marker: u64) -> u64;
extern fn knix_fixture_compare(actual: u64, expected: const u8&) -> i32;

fn same(arg: u64, text: const u8[:]) -> bool {
    return knix_fixture_compare(arg, text[0]) == 0;
}

export fn knix_fixture_main(argc: i32, argv: const u64[3]&) -> i32 {
    if argc != 3 { return 1; }
    let windows = same(argv[1], "windows\0");
    if !windows && !same(argv[1], "linux\0") { return 2; }
    if same(argv[2], "table-limits\0") {
        if abi::call(knix_abi::SYS_WRITEV, 1, 0, 0) != 0 { return 21; }
        if abi::call(knix_abi::SYS_WRITEV, 1, 0, 1) != knix_abi::ERR_FAULT { return 22; }
        if abi::call(knix_abi::SYS_WRITEV, 1, 0, 1025) != knix_abi::ERR_INVAL { return 23; }
        if abi::call(knix_abi::SYS_WRITEV, 2, 0, 0xffffffffffffffff) != knix_abi::ERR_INVAL { return 24; }
        return 42;
    }
    if same(argv[2], "table-last\0") {
        let table = knix_fixture_last_span(abi::address("Z"));
        if abi::call(knix_abi::SYS_WRITEV, 2, table, 1024) != 1 { return 25; }
        return 42;
    }
    if same(argv[2], "table-size\0") {
        let pair: u64[2] = [0, 0x8000000000000000];
        let expected = knix_abi::ERR_INVAL;
        if abi::call(knix_abi::SYS_WRITEV, 1, abi::address(bytes_of(pair)), 1) != expected { return 26; }
        let bad_tail: u64[4] = [abi::address("X"), 1, 0, 0x8000000000000000];
        if abi::call(knix_abi::SYS_WRITEV, 1, abi::address(bytes_of(bad_tail)), 2) != expected { return 27; }
        return 42;
    }
    let exhausted = same(argv[2], "vector-exhausted\0");
    let vector = exhausted || same(argv[2], "vector\0") || same(argv[2], "vector-over\0");
    let over = same(argv[2], "over\0") || same(argv[2], "vector-over\0");
    let edge = same(argv[2], "edge\0") || same(argv[2], "edge-one\0");
    if !over && !edge && !vector && !same(argv[2], "exact\0") { return 3; }
    let payload: u8[4096] = [65; 4096];
    let base = abi::address(payload[..]);
    let marker = abi::address("B");
    for i in 254 {
        let fd = if i % 2 == 0 { 1 } else { 2 };
        if abi::call(knix_abi::SYS_WRITE, fd as u64, base, 4096) != 4096 { return 10; }
    }
    if !windows && abi::call(knix_abi::SYS_WRITE, 1, base, 4096) != 4096 { return 11; }
    if edge {
        let n: u64 = if same(argv[2], "edge-one\0") { 4095 } else { 4096 };
        if abi::call(knix_abi::SYS_WRITE, 2, base, n) != n as i64 { return 12; }
        if n == 4095 && abi::call(knix_abi::SYS_WRITE, 1, marker, 1) != 1 { return 13; }
    } else {
        let length: u64 = if over { 4096 } else { 4095 };
        if exhausted {
            let spans: u64[10] = [base, 0, marker, 1, base, length, marker, 0, marker, 1];
            if abi::call(knix_abi::SYS_WRITEV, 2, abi::address(bytes_of(spans)), 5) != 4096 { return 20; }
        } else if vector {
            let spans: u64[4] = [marker, 1, base, length];
            if abi::call(knix_abi::SYS_WRITEV, 2, abi::address(bytes_of(spans)), 2) != 4096 { return 14; }
        } else {
            if abi::call(knix_abi::SYS_WRITE, 2, marker, 1) != 1 { return 15; }
            if abi::call(knix_abi::SYS_WRITE, 1, base, length) != 4095 { return 16; }
        }
    }
    for i in 2 {
        let fd = (i + 1) as u64;
        if abi::call(knix_abi::SYS_WRITE, fd, base, 0) != 0 { return 17; }
        if abi::call(knix_abi::SYS_WRITE, fd, base, 1) != knix_abi::ERR_FBIG { return 18; }
        let spans: u64[4] = [base, 0, marker, 1];
        if abi::call(knix_abi::SYS_WRITEV, fd, abi::address(bytes_of(spans)), 2) != knix_abi::ERR_FBIG { return 19; }
    }
    return 42;
}
