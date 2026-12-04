import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_x86_64.syscall;

let SIGUSR1: u64 = 10;
let SIGUSR2: u64 = 12;
let SIGPIPE: u64 = 13;
let SIGKILL: u64 = 9;
let SIGSTOP: u64 = 19;
let USR1_MASK: u64 = 0x200;
let USR2_MASK: u64 = 0x800;
let PIPE_MASK: u64 = 0x1000;
let UNMASKABLE: u64 = 0x40100;

struct Action {
    handler: u64,
    mask: u64[16] = [0; 16],
    flags: i32 = 0,
    pad 4,
    restorer: u64 = 0,
}

extern fn sigaction(number: i32, action: const Action&, previous: u64) -> i32;
extern fn knix_fixture_signal_address(invalid: i32) -> u64;
extern fn knix_fixture_signal_vector() -> i32;

fn address(bytes: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(bytes); }

fn call(number: u64, first: u64, second: u64 = 0, third: u64 = 0, fourth: u64 = 0) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(number as u32, first, second, third, fourth, 0, 0);
}

fn current_mask() -> u64 {
    var seen: u64[1] = [0; 1];
    if call(knix_abi::SYS_RT_SIGPROCMASK, 99, 0, address(bytes_of(seen)), 8) != 0 { return 0xffffffffffffffff; }
    return seen[0];
}

fn pending() -> u64 {
    var seen: u64[1] = [0; 1];
    if call(knix_abi::SYS_RT_SIGPENDING, address(bytes_of(seen)), 8) != 0 { return 0xffffffffffffffff; }
    return seen[0];
}

fn check_blocked(requested: u64, mask: u64) -> bool {
    let set: u64[1] = [requested];
    let buffer = address(bytes_of(set));
    if call(knix_abi::SYS_RT_SIGPROCMASK, 0, buffer, 0, 8) != 0 || current_mask() != mask { return false; }
    if call(knix_abi::SYS_TGKILL, 1, 1, SIGUSR1) != 0 || call(knix_abi::SYS_TGKILL, 1, 1, SIGUSR1) != 0 ||
       pending() != mask { return false; }
    return call(knix_abi::SYS_RT_SIGPROCMASK, 1, buffer, 0, 8) == 42 && current_mask() == 0 && pending() == 0;
}

fn check_pipe() -> bool {
    var pair: u32[2] = [0; 2];
    if call(knix_abi::SYS_PIPE2, address(bytes_of(pair)), 0) != 0 || call(knix_abi::SYS_CLOSE, pair[0]) != 0 { return false; }
    let set: u64[1] = [PIPE_MASK];
    let buffer = address(bytes_of(set));
    if call(knix_abi::SYS_RT_SIGPROCMASK, 0, buffer, 0, 8) != 0 ||
       call(knix_abi::SYS_WRITE, pair[1], address("x"), 1) != knix_abi::ERR_PIPE || pending() != PIPE_MASK ||
       call(knix_abi::SYS_RT_SIGPROCMASK, 1, buffer, 0, 8) != 0 || pending() != 0 { return false; }
    return call(knix_abi::SYS_WRITE, pair[1], address("x"), 1) == 43 && call(knix_abi::SYS_CLOSE, pair[1]) == 0;
}

export fn knix_fixture_main(argc: i32) -> i32 {
    if argc > 1 {
        let broken = Action { handler: knix_fixture_signal_address(1), flags: 4 };
        if sigaction(SIGUSR1 as i32, broken, 0) != 0 { return 50; }
        call(knix_abi::SYS_KILL, 1, SIGUSR1);
        return 51;
    }
    var user = Action { handler: knix_fixture_signal_address(0), flags: 4 };
    user.mask[0] = USR2_MASK;
    let pipe = Action { handler: user.handler, flags: 4 };
    if sigaction(SIGUSR1 as i32, user, 0) != 0 || sigaction(SIGPIPE as i32, pipe, 0) != 0 { return 52; }
    if call(knix_abi::SYS_TGKILL, 1, 1, 0) != 0 || call(knix_abi::SYS_TGKILL, 1, 2, 0) != knix_abi::ERR_SRCH ||
       call(knix_abi::SYS_KILL, 1, 65) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_RT_SIGACTION, SIGKILL, 1, 0, 8) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_RT_SIGACTION, SIGSTOP, 1, 0, 8) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_RT_SIGPENDING, 0, 8) != knix_abi::ERR_FAULT ||
       call(knix_abi::SYS_RT_SIGPROCMASK, 0, 1, 0, 8) != knix_abi::ERR_FAULT { return 53; }
    if !check_blocked(USR1_MASK | UNMASKABLE, USR1_MASK) { return 54; }
    if knix_fixture_signal_vector() != 1 || current_mask() != 0 { return 55; }
    if !check_pipe() { return 56; }
    return 42;
}
