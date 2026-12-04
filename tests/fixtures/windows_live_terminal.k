import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_x86_64.syscall;
import knix_core.shim.linux_x86_64.terminal;

let WINCH: u64 = 1 << 27;
let INTERRUPT: u64 = 1 << 1;

fn call(number: u64, first: u64 = 0, second: u64 = 0, third: u64 = 0, fourth: u64 = 0) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(number as u32, first, second, third, fourth, 0, 0);
}

fn pointer(bytes: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(bytes); }

fn write(fd: u64, bytes: const u8[:]) -> bool {
    return call(knix_abi::SYS_WRITE, fd, pointer(bytes), bytes.len as u64) == bytes.len;
}

fn window_is(fd: u64, rows: u16, columns: u16) -> bool {
    var window: u16[4] = [0; 4];
    return call(knix_abi::SYS_IOCTL, fd, knix_tty_abi::TIOCGWINSZ, pointer(bytes_of(window))) == 0 &&
           window[0] == rows && window[1] == columns;
}

fn report_window(fd: u64) {
    var window: u16[4] = [0; 4];
    if call(knix_abi::SYS_IOCTL, fd, knix_tty_abi::TIOCGWINSZ, pointer(bytes_of(window))) != 0 { return; }
    let digits = "0123456789abcdef";
    var values: u8[10] = [0, 0, 0, 0, 58, 0, 0, 0, 0, 10];
    for index in 4 {
        let shift = (3 - index) * 4;
        values[index] = digits[(window[0] >> shift) & 15];
        values[index + 5] = digits[(window[1] >> shift) & 15];
    }
    write(2, "Unexpected PTY rows and columns in hex: ");
    write(2, values[..]);
}

export fn knix_fixture_main(argc: i32) -> i32 {
    let console = argc > 1;
    let tty = call(knix_abi::SYS_OPEN, pointer("/dev/tty\0"), 2);
    if tty < 0 { return 51; }
    let device = tty as u64;
    var owner: u32[1] = [0];
    if call(knix_abi::SYS_IOCTL, device, knix_tty_abi::TIOCGSID, pointer(bytes_of(owner))) != 0 ||
       owner[0] != (call(knix_abi::SYS_GETPID) as u32) { return 52; }
    var attrs: u8[36] = [0; 36];
    for fd in 3 {
        if call(knix_abi::SYS_IOCTL, fd as u64, knix_tty_abi::TCGETS, pointer(attrs[..])) != 0 { return 53; }
    }
    if console {
        if !window_is(device, 27, 83) { report_window(device); return 54; }
    } else {
        let geometry: u16[4] = [33, 88, 0, 0];
        if call(knix_abi::SYS_IOCTL, device, knix_tty_abi::TIOCSWINSZ, pointer(bytes_of(geometry))) != 0 { return 54; }
    }
    let signals: u64[1] = [WINCH | INTERRUPT];
    if call(knix_abi::SYS_RT_SIGPROCMASK, 0, pointer(bytes_of(signals)), 0, 8) != 0 ||
       !write(1, "KNIX_LIVE_READY\n") { return 55; }
    var line: u8[16] = [0; 16];
    let expected: const u8[:] = if console { "h\xc3\xa9llo\n" } else { "hello\n" };
    let length = call(knix_abi::SYS_READ, 0, pointer(line[..]), 16);
    if length != expected.len || line[..expected.len] != expected { return 56; }
    if console {
        var pending: u64[1] = [0];
        for attempt in 100 {
            if window_is(device, 34, 103) { break; }
            if call(knix_abi::SYS_POLL, 0, 0, 20) != 0 { return 57; }
        }
        if !window_is(device, 34, 103) || call(knix_abi::SYS_RT_SIGPENDING, pointer(bytes_of(pending)), 8) != 0 ||
           pending[0] != (WINCH | INTERRUPT) { return 57; }
    } else {
        if !window_is(device, 33, 88) || call(knix_abi::SYS_READ, 0, pointer(line[..]), 16) != 0 { return 58; }
        let chunk: u8[256] = [65; 256];
        for i in 640 {
            if !write(1, chunk[..]) { return 59; }
        }
        if !write(1, "\n") { return 60; }
    }
    return if write(2, "KNIX_LIVE_PASSED\n") { 42 } else { 61 };
}
