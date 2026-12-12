import knix_core from "../../src";
import knix_core.shim.linux_x86_64.syscall;
import fixtures from ".";
import fixtures.linux_regression_abi;

namespace abi = knix_regression_abi;

let PAGE: u64 = 4096;
let MAP_FILE = "o23-map.bin\0";
let CHILD_FILE = "o23-child.bin\0";
let READY = "o23-ready\0";
let GO = "o23-go\0";
let CREATE_RW: u64 = 0xc2; // O_CREAT | O_EXCL | O_RDWR

extern fn knix_fixture_compare(actual: u64, expected: const u8&) -> i32;
extern fn knix_fixture_copy_memory(target: u64, source: u64, length: u64);

fn open(path: const u8[:], flags: u64) -> i64 {
    return abi::call(knix_abi::SYS_OPENAT, abi::CWD, abi::address(path), flags, 0x180);
}

fn close(fd: i64) -> i64 { return abi::call(knix_abi::SYS_CLOSE, fd as u64); }

fn write(fd: u64, data: const u8[:]) -> i64 {
    return abi::call(knix_abi::SYS_WRITE, fd, abi::address(data), data.len as u64);
}

fn wake_host() -> bool {
    let fd = open(READY, CREATE_RW);
    return fd >= 0 && close(fd) == 0;
}

fn wait_host() -> bool {
    let delay: u64[2] = [0, 10000000];
    for _ in 500 {
        let fd = open(GO, 0);
        if fd >= 0 { return close(fd) == 0; }
        if fd != knix_abi::ERR_NOENT ||
           abi::call(knix_abi::SYS_NANOSLEEP, abi::address(bytes_of(delay))) != 0 { return false; }
    }
    return false;
}

fn store(at: u64, data: const u8[:]) {
    knix_fixture_copy_memory(at, abi::address(data), data.len as u64);
}

fn matches(at: u64, expected: const u8[:]) -> bool {
    var data: u8[8] = [0; 8];
    knix_fixture_copy_memory(abi::address(data[..]), at, 8);
    return data[..] == expected;
}

fn truncate(length: u64) -> i64 {
    return abi::call(knix_abi::SYS_TRUNCATE, abi::address(MAP_FILE), length);
}

fn mapped_writeback() -> i32 {
    let opened = open(MAP_FILE, CREATE_RW);
    if opened < 0 { return 10; }
    let fd = opened as u64;
    if abi::call(knix_abi::SYS_FTRUNCATE, fd, 2 * PAGE) != 0 { return 11; }
    let mapped = abi::call(knix_abi::SYS_MMAP, 0, 2 * PAGE, 3, 1, fd, 0);
    if mapped < 0 { return 12; }
    let base = mapped as u64;
    store(base, "synced!!");
    if abi::call(knix_abi::SYS_MSYNC, base, PAGE, 4) != 0 { return 13; }
    // Let the host read the file while the live mapping is still held.
    if !wake_host() || !wait_host() { return 14; }

    let zero: u8[8] = [0; 8];
    store(base + 8, "retained");
    store(base + PAGE + 8, "discard!");
    if truncate(32) != 0 || abi::call(knix_abi::SYS_LSEEK, fd, 0, 2) != 32 ||
       abi::call(knix_abi::SYS_FTRUNCATE, fd, 2 * PAGE) != 0 { return 15; }
    if !matches(base + 8, "retained") || !matches(base + PAGE + 8, zero[..]) { return 16; }

    store(base + 16, "fd-kept!");
    store(base + 32, "drop-fd!");
    if abi::call(knix_abi::SYS_FTRUNCATE, fd, 24) != 0 ||
       abi::call(knix_abi::SYS_LSEEK, fd, 0, 2) != 24 || truncate(2 * PAGE) != 0 { return 17; }
    if !matches(base + 16, "fd-kept!") || !matches(base + 32, zero[..]) || close(opened) != 0 { return 18; }
    // Leave the mapping live and dirty at normal process exit.
    store(base + 24, "on-exit!");
    return 42;
}

fn exhaust_output() -> bool {
    let bytes: u8[PAGE] = [81; PAGE]; // 'Q'
    let diagnostic = "o23-err\n";
    if write(2, diagnostic) != diagnostic.len { return false; }
    for _ in 256 {
        let n = write(1, bytes[..]);
        if n == (PAGE as i64) { continue; }
        return n > 0 && n < (PAGE as i64) &&
               write(1, "X") == knix_abi::ERR_FBIG && write(2, "X") == knix_abi::ERR_FBIG;
    }
    return false;
}

fn cleanup(timeout: bool, quota: bool) -> i32 {
    var hold: i32[2] = [-1, -1];
    if abi::call(knix_abi::SYS_PIPE2, abi::address(bytes_of(hold)), 0) != 0 { return 20; }
    let child = abi::fork_process();
    if child < 0 { return 21; }
    if child == 0 {
        if close(hold[1]) != 0 { return 22; }
        let fd = open(CHILD_FILE, CREATE_RW);
        if fd < 0 || write(fd as u64, "child-held\n") != 11 || !wake_host() { return 23; }
        // Retain the fd until session cleanup; the parent never writes to this pipe.
        var byte: u8[1] = [0];
        abi::call(knix_abi::SYS_READ, hold[0] as u64, abi::address(byte[..]), 1);
        return 24;
    }
    if close(hold[0]) != 0 { return 25; }
    if timeout {
        var status: u32[1] = [0];
        abi::call(knix_abi::SYS_WAIT4, child as u64, abi::address(bytes_of(status)));
        return 26;
    }
    if !wait_host() { return 27; }
    if quota && !exhaust_output() { return 28; }
    return 42;
}

// Synchronize with the sampler only after child, file, and mapping cleanup.
fn resident() -> i32 {
    let stop = "stop\0";
    while true {
        for _ in 100 {
            let fd = open(MAP_FILE, 0x42);
            if fd < 0 || close(fd) != 0 { return 31; }
            let page = abi::call(knix_abi::SYS_MMAP, 0, PAGE, 3, 0x22, 0, 0);
            if page < 0 { return 32; }
            store(page as u64, "resident");
            if abi::call(knix_abi::SYS_MUNMAP, page as u64, PAGE) != 0 { return 33; }
            let child = abi::fork_process();
            if child < 0 { return 34; }
            if child == 0 { return 42; }
            var status: u32[1] = [0];
            if abi::call(knix_abi::SYS_WAIT4, child as u64, abi::address(bytes_of(status))) != child ||
               status[0] != 10752 { return 35; }
        }
        // Stay idle while the host samples handles. Polling o23-go during
        // sampling can momentarily add a directory or workspace handle.
        let pause: u64[2] = [0, 500000000];
        if !wake_host() || abi::call(knix_abi::SYS_NANOSLEEP, abi::address(bytes_of(pause))) != 0 ||
           !wait_host() { return 36; }
        if abi::call(knix_abi::SYS_UNLINKAT, abi::CWD, abi::address(GO)) != 0 { return 37; }
        let fd = open(stop, 0);
        if fd >= 0 { return if close(fd) == 0 { 42 } else { 38 }; }
        if fd != knix_abi::ERR_NOENT { return 39; }
    }
    return 40;
}

export fn knix_fixture_main(argc: i32, argv: const u64[2]&) -> i32 {
    if argc != 2 { return 1; }
    let soak = "resident\0";
    if knix_fixture_compare(argv[1], soak[0]) == 0 { return resident(); }
    let maps = "maps\0";
    let timeout = "timeout\0";
    let quota = "quota\0";
    let exit_case = "exit\0";
    if knix_fixture_compare(argv[1], maps[0]) == 0 { return mapped_writeback(); }
    if knix_fixture_compare(argv[1], timeout[0]) == 0 { return cleanup(true, false); }
    if knix_fixture_compare(argv[1], quota[0]) == 0 { return cleanup(false, true); }
    if knix_fixture_compare(argv[1], exit_case[0]) == 0 { return cleanup(false, false); }
    return 2;
}
