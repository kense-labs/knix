import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_x86_64.syscall;

let SIGHUP: u64 = 1;
let SIGKILL: u64 = 9;
let SIGUSR1: u64 = 10;
let SIGCHLD: u64 = 17;
let SIGCONT: u64 = 18;
let SIGSTOP: u64 = 19;
let SIGTSTP: u64 = 20;
let WNOHANG: u64 = 1;
let WUNTRACED: u64 = 2;
let WCONTINUED: u64 = 8;

struct Action {
    handler: u64,
    mask: u64[16] = [0; 16],
    flags: i32 = 4,
    pad 4,
    restorer: u64 = 0,
}

extern fn sigaction(number: i32, action: const Action&, previous: u64) -> i32;
extern fn knix_fixture_job_handler() -> u64;
extern fn knix_fixture_job_notice(record: u32[4]&);

fn address(bytes: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(bytes); }

fn call(number: u64, first: u64 = 0, second: u64 = 0, third: u64 = 0, fourth: u64 = 0) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(number as u32, first, second, third, fourth, 0, 0);
}

fn install(number: u64, flags: i32 = 4) -> bool {
    let action = Action { handler: knix_fixture_job_handler(), flags: flags };
    return sigaction(number as i32, action, 0) == 0;
}

fn notice(number: u64, code: u32, sender: u64, value: u32) -> bool {
    var record: u32[4] = [0; 4];
    knix_fixture_job_notice(record);
    return record[0] == number && record[1] == code && record[2] == sender && record[3] == value;
}

fn wait_for(target: u64, options: u64, expected: i64, status: u32) -> bool {
    var word: u32[1] = [0xffffffff; 1];
    let result = call(knix_abi::SYS_WAIT4, target, address(bytes_of(word)), options);
    return result == expected && (expected <= 0 || word[0] == status);
}

fn same_group_child(parent: u64, ready: u64, release: u64) -> i32 {
    let pid = call(knix_abi::SYS_GETPID) as u64;
    if !install(SIGUSR1) { return 51; }
    let mask: u64[1] = [0x200];
    if call(knix_abi::SYS_RT_SIGPROCMASK, 0, address(bytes_of(mask)), 0, 8) != 0 ||
       call(knix_abi::SYS_KILL, pid, SIGSTOP) != 0 { return 52; }
    var pending: u64[1] = [0; 1];
    if call(knix_abi::SYS_GETPGRP) != (pid as i64) ||
       call(knix_abi::SYS_RT_SIGPENDING, address(bytes_of(pending)), 8) != 0 || pending[0] != mask[0] ||
       call(knix_abi::SYS_RT_SIGPROCMASK, 1, address(bytes_of(mask)), 0, 8) != 0 ||
       !notice(SIGUSR1, 0xfffffffa, parent, 0) { return 53; }
    var byte: u8[1] = [0; 1];
    if call(knix_abi::SYS_WRITE, ready, address("r"), 1) != 1 ||
       call(knix_abi::SYS_READ, release, address(byte[..]), 1) != 1 { return 54; }
    return 55;
}

fn check_stop_continue(parent: u64) -> i32 {
    var ready: u32[2] = [0; 2];
    var release: u32[2] = [0; 2];
    if call(knix_abi::SYS_PIPE, address(bytes_of(ready))) != 0 ||
       call(knix_abi::SYS_PIPE, address(bytes_of(release))) != 0 { return 61; }
    let child = call(knix_abi::SYS_FORK);
    if child == 0 { return same_group_child(parent, ready[1], release[0]); }
    if child < 0 { return 62; }
    let pid = child as u64;
    let group = (-child) as! u64;
    if !wait_for(pid, WUNTRACED, child, 0x137f) || !notice(SIGCHLD, 5, pid, 19) ||
       !wait_for(pid, WUNTRACED | WNOHANG, 0, 0) { return 63; }
    if call(knix_abi::SYS_GETPGID, pid) != (parent as i64) ||
       call(knix_abi::SYS_SETPGID, pid, 0) != 0 || call(knix_abi::SYS_GETPGID, pid) != child ||
       call(knix_abi::SYS_GETSID, pid) != (parent as i64) || call(knix_abi::SYS_KILL, 0, 0) != 0 ||
       !wait_for(0, WNOHANG, knix_abi::ERR_CHILD, 0) { return 64; }
    if call(knix_abi::SYS_TGKILL, parent, pid, 0) != knix_abi::ERR_SRCH ||
       call(knix_abi::SYS_TGKILL, 0, pid, 0) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_TGKILL, pid, pid, SIGUSR1) != 0 || call(knix_abi::SYS_TKILL, pid, 0) != 0 ||
       call(knix_abi::SYS_KILL, group, SIGCONT) != 0 || !notice(SIGCHLD, 6, pid, 18) ||
       !wait_for(group, WCONTINUED, child, 0xffff) || !wait_for(group, WCONTINUED | WNOHANG, 0, 0) { return 65; }
    var byte: u8[1] = [0; 1];
    if call(knix_abi::SYS_CLOSE, ready[1]) != 0 || call(knix_abi::SYS_READ, ready[0], address(byte[..]), 1) != 1 ||
       byte[..] != "r" || call(knix_abi::SYS_CLOSE, ready[0]) != 0 || call(knix_abi::SYS_CLOSE, release[0]) != 0 { return 66; }
    if call(knix_abi::SYS_KILL, group, SIGTSTP) != 0 || !wait_for(group, WUNTRACED, child, 0x147f) ||
       call(knix_abi::SYS_KILL, group, SIGKILL) != 0 || !wait_for(group, 0, child, 9) ||
       !notice(SIGCHLD, 2, pid, 9) || call(knix_abi::SYS_CLOSE, release[1]) != 0 ||
       call(knix_abi::SYS_KILL, group, 0) != knix_abi::ERR_SRCH { return 67; }
    return 0;
}

fn check_group_signal() -> bool {
    let first = call(knix_abi::SYS_FORK);
    if first == 0 {
        call(knix_abi::SYS_KILL, call(knix_abi::SYS_GETPID) as u64, SIGSTOP);
        call(knix_abi::SYS_EXIT_GROUP, 72);
    }
    if first < 0 || call(knix_abi::SYS_SETPGID, first as u64, 0) != 0 { return false; }
    let second = call(knix_abi::SYS_FORK);
    if second == 0 {
        call(knix_abi::SYS_KILL, call(knix_abi::SYS_GETPID) as u64, SIGSTOP);
        call(knix_abi::SYS_EXIT_GROUP, 73);
    }
    let group = (-first) as! u64;
    if second < 0 || call(knix_abi::SYS_SETPGID, second as u64, first as u64) != 0 ||
       !wait_for(first as u64, WUNTRACED, first, 0x137f) ||
       !wait_for(second as u64, WUNTRACED, second, 0x137f) ||
       call(knix_abi::SYS_KILL, group, SIGKILL) != 0 { return false; }
    return wait_for(first as u64, 0, first, 9) && wait_for(second as u64, 0, second, 9);
}

fn check_session() -> bool {
    let pid = call(knix_abi::SYS_FORK);
    if pid == 0 {
        let child_pid = call(knix_abi::SYS_GETPID);
        if call(knix_abi::SYS_SETSID) != child_pid || call(knix_abi::SYS_GETSID) != child_pid ||
           call(knix_abi::SYS_GETPGRP) != child_pid || call(knix_abi::SYS_SETPGID) != knix_abi::ERR_PERM ||
           call(knix_abi::SYS_KILL, child_pid as u64, SIGTSTP) != 0 { call(knix_abi::SYS_EXIT_GROUP, 74); }
        call(knix_abi::SYS_KILL, child_pid as u64, SIGSTOP);
        call(knix_abi::SYS_EXIT_GROUP, 7);
    }
    return pid > 0 && wait_for(pid as u64, WUNTRACED, pid, 0x137f) &&
           call(knix_abi::SYS_GETSID, pid as u64) == pid &&
           call(knix_abi::SYS_SETPGID, pid as u64, 0) == knix_abi::ERR_PERM &&
           call(knix_abi::SYS_KILL, pid as u64, SIGCONT) == 0 && wait_for(pid as u64, 0, pid, 0x700);
}

fn check_exec() -> bool {
    let pid = call(knix_abi::SYS_FORK);
    if pid == 0 {
        let path = address("/job\0");
        let args: u64[3] = [path, address("exec\0"), 0];
        call(knix_abi::SYS_EXECVE, path, address(bytes_of(args)));
        call(knix_abi::SYS_EXIT_GROUP, 75);
    }
    return pid > 0 && wait_for(pid as u64, WUNTRACED, pid, 0x137f) &&
           call(knix_abi::SYS_SETPGID, pid as u64, 0) == knix_abi::ERR_ACCES &&
           call(knix_abi::SYS_KILL, pid as u64, SIGCONT) == 0 && wait_for(pid as u64, 0, pid, 0x700);
}

fn check_orphan_resume(parent: u64) -> bool {
    var channel: u32[2] = [0; 2];
    if call(knix_abi::SYS_PIPE, address(bytes_of(channel))) != 0 { return false; }
    let supervisor = call(knix_abi::SYS_FORK);
    if supervisor == 0 {
        let pid = call(knix_abi::SYS_GETPID);
        if call(knix_abi::SYS_SETSID) != pid { call(knix_abi::SYS_EXIT_GROUP, 76); }
        let worker = call(knix_abi::SYS_FORK);
        if worker == 0 {
            if !install(SIGHUP) { call(knix_abi::SYS_EXIT_GROUP, 77); }
            call(knix_abi::SYS_KILL, call(knix_abi::SYS_GETPID) as u64, SIGSTOP);
            let passed = notice(SIGHUP, 128, 0, 0) && call(knix_abi::SYS_GETPPID) == (parent as i64);
            call(knix_abi::SYS_EXIT_GROUP, if passed { 13 } else { 78 });
        }
        if worker < 0 || call(knix_abi::SYS_SETPGID, worker as u64, 0) != 0 ||
           !wait_for(worker as u64, WUNTRACED, worker, 0x137f) { call(knix_abi::SYS_EXIT_GROUP, 79); }
        let word: u64[1] = [worker as u64];
        let sent = call(knix_abi::SYS_WRITE, channel[1], address(bytes_of(word)), 8);
        call(knix_abi::SYS_EXIT_GROUP, if sent == 8 { 12 } else { 80 });
    }
    var worker: u64[1] = [0; 1];
    return supervisor > 0 && call(knix_abi::SYS_CLOSE, channel[1]) == 0 &&
           call(knix_abi::SYS_READ, channel[0], address(bytes_of(worker)), 8) == 8 &&
           call(knix_abi::SYS_CLOSE, channel[0]) == 0 &&
           wait_for(supervisor as u64, 0, supervisor, 12 * 256) &&
           wait_for(worker[0], 0, worker[0] as i64, 13 * 256);
}

fn check_auto_reap() -> bool {
    if !install(SIGCHLD, 6) { return false; }
    let pid = call(knix_abi::SYS_FORK);
    if pid == 0 { call(knix_abi::SYS_EXIT_GROUP, 8); }
    return pid > 0 && wait_for(pid as u64, 0, knix_abi::ERR_CHILD, 0) &&
           notice(SIGCHLD, 1, pid as u64, 8);
}

export fn knix_fixture_main(argc: i32) -> i32 {
    let pid = call(knix_abi::SYS_GETPID);
    if argc > 1 {
        call(knix_abi::SYS_KILL, pid as u64, SIGSTOP);
        return 7;
    }
    if pid <= 0 || call(knix_abi::SYS_GETPGID) != pid || call(knix_abi::SYS_GETSID) != pid ||
       call(knix_abi::SYS_SETSID) != knix_abi::ERR_PERM || !install(SIGCHLD) { return 60; }
    let control = check_stop_continue(pid as u64);
    if control != 0 { return control; }
    if !check_group_signal() { return 68; }
    if !check_session() { return 69; }
    if !check_exec() { return 70; }
    if !check_orphan_resume(pid as u64) { return 71; }
    if !check_auto_reap() { return 72; }
    let message = "guest process group and signals passed\n";
    return if call(knix_abi::SYS_WRITE, 1, address(message), message.len as u64) == message.len { 42 } else { 79 };
}
