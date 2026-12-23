import knix_core;
import knix_core.shim.linux_x86_64.syscall;
import .linux_regression_abi;

namespace abi = knix_regression_abi;

fn open(path: const u8[:], flags: u64) -> i64 {
    return abi::call(knix_abi::SYS_OPENAT, abi::CWD, abi::address(path), flags, 0x180);
}

export fn knix_fixture_main() -> i32 {
    let create: u64 = 0x241;
    if open("/dev/new\0", create) >= 0 { return 81; }
    if open("/dev/termination-log\0", create | 0x80) != knix_abi::ERR_EXIST { return 82; }
    let log = open("/dev/termination-log\0", create);
    if log < 0 || abi::call(knix_abi::SYS_WRITE, log as u64, abi::address("ok"), 2) != 2 { return 83; }
    if abi::call(knix_abi::SYS_CLOSE, log as u64) != 0 { return 84; }
    let shm = open("/dev/shm/shared\0", create | 0x80);
    if shm < 0 || abi::call(knix_abi::SYS_CLOSE, shm as u64) != 0 { return 85; }
    return 42;
}
