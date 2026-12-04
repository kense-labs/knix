import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_x86_64.syscall;

let AT_FDCWD: u64 = 0xffffff9c;
let PAGE: u64 = 4096;
let WINDOW: u64 = 16 * PAGE;

extern fn knix_fixture_copy_memory(target: u64, source: u64, length: u64);

fn address(bytes: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(bytes); }

fn call(number: u64, a: u64 = 0, b: u64 = 0, c: u64 = 0, d: u64 = 0, e: u64 = 0, f: u64 = 0) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(number as u32, a, b, c, d, e, f);
}

fn map(file: u64, start: u64 = 0, permissions: u64 = 3, flags: u64 = 2, offset: u64 = PAGE) -> i64 {
    return call(knix_abi::SYS_MMAP, start, 18 * PAGE, permissions, flags, file, offset);
}

fn word(source: u64) -> u64 {
    var data: u64[1] = [0];
    knix_fixture_copy_memory(address(bytes_of(data)), source, 8);
    return data[0];
}

fn check() -> i32 {
    let name = address("/work/mapped.bin\0");
    let descriptor = call(knix_abi::SYS_OPENAT, AT_FDCWD, name, 0x242, 0x1a4);
    if descriptor < 0 { return 51; }
    let file = descriptor as u64;
    if call(knix_abi::SYS_PWRITE64, file, address("original"), 8, PAGE) != 8 ||
       call(knix_abi::SYS_PWRITE64, file, address("late"), 4, PAGE + WINDOW) != 4 ||
       call(knix_abi::SYS_LSEEK, file, 3, 0) != 3 { return 52; }

    let s = map(file);
    if s < 0 { return 53; }
    let start = s as u64;
    let base = word(start);
    if base != 0x6c616e696769726f || word(start + WINDOW) != 0x6574616c ||
       call(knix_abi::SYS_LSEEK, file, 0, 1) != 3 ||
       map(file, start, 5, 0x12) != knix_abi::ERR_ACCES || word(start) != base ||
       map(file, 0, 1, 2, PAGE + 1) != knix_abi::ERR_INVAL { return 54; }
    let write_only = call(knix_abi::SYS_OPENAT, AT_FDCWD, name, 1);
    if write_only < 0 || map(write_only as u64, start, 3, 0x12) != knix_abi::ERR_ACCES ||
       call(knix_abi::SYS_CLOSE, write_only as u64) != 0 || word(start) != base { return 55; }
    if call(knix_abi::SYS_MPROTECT, start, PAGE, 5) != knix_abi::ERR_ACCES ||
       call(knix_abi::SYS_MPROTECT, start, PAGE, 0) != 0 ||
       call(knix_abi::SYS_MPROTECT, start, PAGE, 3) != 0 { return 56; }
    let other = map(file, 0, 1);
    if other < 0 || other == s || call(knix_abi::SYS_CLOSE, file) != 0 { return 57; }
    knix_fixture_copy_memory(start, address("private!"), 8);
    if word(start) != 0x2165746176697270 || word(other as u64) != base { return 58; }

    let child = call(knix_abi::SYS_FORK);
    if child == 0 {
        let inherited = word(start) == 0x2165746176697270;
        knix_fixture_copy_memory(start, address("child---"), 8);
        call(knix_abi::SYS_EXIT_GROUP, if inherited { 9 } else { 59 });
    }
    var status: u32[1] = [0];
    if child <= 0 || call(knix_abi::SYS_WAIT4, child as u64, address(bytes_of(status))) != child ||
       status[0] != 0x900 || word(start) != 0x2165746176697270 { return 59; }

    let eof = call(knix_abi::SYS_FORK);
    if eof == 0 {
        let observed = word(start + WINDOW + PAGE);
        call(knix_abi::SYS_EXIT_GROUP, observed & 255);
    }
    if eof <= 0 || call(knix_abi::SYS_WAIT4, eof as u64, address(bytes_of(status))) != eof ||
       status[0] != 7 { return 60; }
    if call(knix_abi::SYS_MUNMAP, start, 18 * PAGE) != 0 ||
       call(knix_abi::SYS_MUNMAP, other as u64, 18 * PAGE) != 0 { return 61; }
    return 0;
}

export fn knix_fixture_main() -> i32 { return check(); }
