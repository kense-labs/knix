import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_x86_64.process;
import knix_core.shim.linux_x86_64.syscall;

namespace abi = knix_process_abi;

let NONBLOCK: u64 = 0x800;

fn address(data: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(data); }

fn call(op: u64, a: u64 = 0, b: u64 = 0, c: u64 = 0, d: u64 = 0) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(op as u32, a, b, c, d, 0, 0);
}

fn dumpable() -> i64 { return call(knix_abi::SYS_PRCTL, abi::PR_GET_DUMPABLE, 1, 2, 3); }

fn set_dumpable(value: u64) -> i64 { return call(knix_abi::SYS_PRCTL, abi::PR_SET_DUMPABLE, value, 2, 3); }

fn copy_fd(pidfd: u64, target: u64, flags: u64 = 0) -> i64 {
    return call(knix_abi::SYS_PIDFD_GETFD, pidfd, target, flags);
}

fn self_copy() -> i32 {
    let event = call(knix_abi::SYS_EVENTFD2);
    let opened = call(knix_abi::SYS_PIDFD_OPEN, call(knix_abi::SYS_GETPID) as u64);
    if event < 0 || opened < 0 || set_dumpable(2) != knix_abi::ERR_INVAL || set_dumpable(0) != 0 || dumpable() != 0 {
        return 220;
    }
    let fd = event as u64;
    let pidfd = opened as u64;
    if copy_fd(pidfd, fd, 1) != knix_abi::ERR_INVAL || copy_fd(fd, fd) != knix_abi::ERR_BADF ||
       copy_fd(pidfd, 0xffffffff) != knix_abi::ERR_BADF ||
       copy_fd(abi::PIDFD_SELF_THREAD_GROUP as! u64, fd) != knix_abi::ERR_BADF { return 221; }
    let copied = copy_fd(pidfd, fd);
    if copied < 0 || call(knix_abi::SYS_FCNTL, copied as u64, 1) != 1 || call(knix_abi::SYS_FCNTL, fd, 1) != 0 {
        return 222;
    }
    var saved: u64[2] = [0; 2];
    let limits = address(bytes_of(saved));
    if call(knix_abi::SYS_PRLIMIT64, 0, 7, 0, limits) != 0 { return 223; }
    let limited: u64[2] = [0, saved[1]];
    if call(knix_abi::SYS_PRLIMIT64, 0, 7, address(bytes_of(limited))) != 0 ||
       copy_fd(pidfd, fd) != knix_abi::ERR_MFILE || call(knix_abi::SYS_PRLIMIT64, 0, 7, limits) != 0 { return 224; }
    return if call(knix_abi::SYS_CLOSE, copied as u64) == 0 && call(knix_abi::SYS_CLOSE, pidfd) == 0 &&
              call(knix_abi::SYS_CLOSE, fd) == 0 && set_dumpable(1) == 0 && dumpable() == 1 { 0 } else { 225 };
}

fn send(fd: u64, value: u64) -> bool {
    let word: u64[1] = [value];
    return call(knix_abi::SYS_WRITE, fd, address(bytes_of(word)), 8) == 8;
}

fn receive(fd: u64) -> i64 {
    var word: u64[1] = [0];
    let read = call(knix_abi::SYS_READ, fd, address(bytes_of(word)), 8);
    return if read == 8 { word[0] as i64 } else { read };
}

fn child(control: u64, reply: u64) -> i32 {
    let opened = call(knix_abi::SYS_EVENTFD2, 7);
    if opened < 0 || !send(reply, opened as u64) || receive(control) != 1 { return 226; }
    let fd = opened as u64;
    if call(knix_abi::SYS_FCNTL, fd, 3) != ((NONBLOCK | 2) as i64) || receive(fd) != 11 ||
       set_dumpable(0) != 0 || dumpable() != 0 || !send(reply, 2) || receive(control) != 2 { return 227; }
    if receive(fd) != 19 || set_dumpable(1) != 0 || !send(reply, 3) || receive(control) != 3 { return 228; }
    return 37;
}

fn cross_process_copy() -> i32 {
    var control: u32[2] = [0; 2];
    var reply: u32[2] = [0; 2];
    if call(knix_abi::SYS_PIPE2, address(bytes_of(control))) != 0 ||
       call(knix_abi::SYS_PIPE2, address(bytes_of(reply))) != 0 { return 230; }
    let pid = call(knix_abi::SYS_FORK);
    if pid == 0 {
        call(knix_abi::SYS_CLOSE, control[1]);
        call(knix_abi::SYS_CLOSE, reply[0]);
        call(knix_abi::SYS_EXIT_GROUP, child(control[0], reply[1]) as u64);
        return 231;
    }
    if pid < 0 || call(knix_abi::SYS_CLOSE, control[0]) != 0 || call(knix_abi::SYS_CLOSE, reply[1]) != 0 { return 232; }
    let opened = call(knix_abi::SYS_PIDFD_OPEN, pid as u64);
    let child_fd = receive(reply[0]);
    if opened < 0 || child_fd < 0 { return 233; }
    let pidfd = opened as u64;
    let source = child_fd as u64;
    let copied = copy_fd(pidfd, source);
    if copied < 0 { return 234; }
    let fd = copied as u64;
    if receive(fd) != 7 || call(knix_abi::SYS_FCNTL, fd, 1) != 1 || call(knix_abi::SYS_FCNTL, fd, 4, NONBLOCK) != 0 ||
       receive(fd) != knix_abi::ERR_AGAIN || !send(fd, 11) || !send(control[1], 1) || receive(reply[0]) != 2 { return 235; }
    if dumpable() != 1 || copy_fd(pidfd, source) != knix_abi::ERR_PERM || copy_fd(pidfd, 0xffffffff) != knix_abi::ERR_PERM ||
       !send(fd, 19) || !send(control[1], 2) || receive(reply[0]) != 3 { return 236; }
    let again = copy_fd(pidfd, source);
    if again < 0 || call(knix_abi::SYS_FCNTL, again as u64, 3) != ((NONBLOCK | 2) as i64) ||
       call(knix_abi::SYS_CLOSE, again as u64) != 0 || !send(control[1], 3) { return 237; }
    var info: u32[32] = [0; 32];
    let output = address(bytes_of(info));
    if call(knix_abi::SYS_WAITID, abi::P_PIDFD, pidfd, output, abi::WEXITED | abi::WNOWAIT) != 0 || info[6] != 37 ||
       copy_fd(pidfd, source) != knix_abi::ERR_SRCH ||
       call(knix_abi::SYS_WAITID, abi::P_PIDFD, pidfd, output, abi::WEXITED) != 0 ||
       copy_fd(pidfd, source) != knix_abi::ERR_SRCH { return 238; }
    return if send(fd, 23) && receive(fd) == 23 && call(knix_abi::SYS_CLOSE, fd) == 0 &&
              call(knix_abi::SYS_CLOSE, pidfd) == 0 && call(knix_abi::SYS_CLOSE, control[1]) == 0 &&
              call(knix_abi::SYS_CLOSE, reply[0]) == 0 { 0 } else { 239 };
}

export fn knix_fixture_main() -> i32 {
    let initial = self_copy();
    return if initial == 0 { cross_process_copy() } else { initial };
}
