import knix_core from "../../src";
import futex_waitv_calls;
import knix_core.shim.linux_x86_64.syscall;

namespace raw = knix_fixture_waitv;

extern fn knix_fixture_copy_memory(target: u64, source: u64, length: u64);

fn check_ids(uid: bool, expected: u32) -> bool {
    let x86: u32 = if uid { 118 } else { 120 };
    let arm: u32 = if uid { 148 } else { 150 };
    var ids: u32[3] = [0xffffffff; 3];
    let base = raw::address(bytes_of(ids));
    if raw::call(x86, arm, base, base + 4, base + 8) != 0 { return false; }
    for id in ids { if id != expected { return false; } }

    ids = [0xffffffff; 3];
    if raw::call(x86, arm, base, 0, base + 8) != knix_abi::ERR_FAULT ||
       ids[0] != expected || ids[1] != 0xffffffff || ids[2] != 0xffffffff { return false; }
    return raw::call(x86, arm, base + 4, base + 4, base + 4) == 0 && ids[1] == expected;
}

export fn knix_fixture_main(argc: i32, argv: const u64[2]&) -> i32 {
    var mode: u8[1] = [0];
    if argc == 2 { knix_fixture_copy_memory(raw::address(mode[..]), argv[1], 1); }
    let uid: u32 = if mode[0] == 'c' { 4242 } else if mode[0] == 'r' { 0 } else { 1000 };
    let gid: u32 = if mode[0] == 'c' { 702 } else if mode[0] == 'r' { 0 } else { 1000 };
    if raw::call(102, 174) != uid || raw::call(107, 175) != uid { return 41; }
    if raw::call(104, 176) != gid || raw::call(108, 177) != gid { return 42; }
    if !check_ids(true, uid) { return 43; }
    if !check_ids(false, gid) { return 44; }
    if raw::call(115, 158, 0, 1) != 0 || raw::call(115, 158, 1, 1) != 0 ||
       raw::call(115, 158, 0xffffffff, 1) != knix_abi::ERR_INVAL { return 45; }
    return 0;
}
