import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_statfs;
import knix_core.shim.linux_x86_64.process;
import knix_core.shim.linux_x86_64.readiness;
import knix_core.shim.linux_x86_64.syscall;
import fixtures from ".";
import fixtures.pthread_api;

namespace abi = knix_process_abi;

let NONBLOCK: u64 = 0x800;
let SIGNAL: u64 = 35;
let PAYLOAD: u64 = 0x12345678fedcba98;
let CANARY: u32 = 0xa5a5a5a5;

fn addr(bytes: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(bytes); }

fn call(operation: u64, a: u64 = 0, b: u64 = 0, c: u64 = 0, d: u64 = 0, e: u64 = 0) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(operation as u32, a, b, c, d, e, 0);
}

fn mask_signal() -> bool {
    let mask: u64[1] = [(1 as u64) << (SIGNAL - 1)];
    return call(knix_abi::SYS_RT_SIGPROCMASK, 0, addr(bytes_of(mask)), 0, 8) == 0;
}

fn poll(fd: u64, timeout: u64) -> i64 {
    var record: u32[2] = [fd as u32, 0x145];
    let result = call(knix_abi::SYS_POLL, addr(bytes_of(record)), 1, timeout);
    return if result >= 0 { record[1] >> 16 } else { result };
}

fn wait_thread_reaped(fd: u64) -> bool {
    let pause: u64[2] = [0, 1_000_000];
    for _ in 1000 {
        let events = poll(fd, 1);
        if events == 0x51 { return true; }
        // The pidfd may become readable before the thread is reaped.
        if events == 0x41 { call(knix_abi::SYS_NANOSLEEP, addr(bytes_of(pause))); }
        else if events != 0 { return false; }
    }
    return false;
}

fn waitid(which: u64, id: u64, options: u64, info: u32[32]&, usage: u64 = 0) -> i64 {
    return call(knix_abi::SYS_WAITID, which, id, addr(bytes_of(info)), options, usage);
}

fn matches(info: const u32[32]&, pid: u64, uid: u64, code: u32, value: u32) -> bool {
    return info[0] == 17 && info[1] == 0 && info[2] == code && info[3] == CANARY &&
           info[4] == pid && info[5] == uid && info[6] == value && info[7] == CANARY;
}

fn empty_info(info: const u32[32]&) -> bool {
    return info[0] == 0 && info[1] == 0 && info[2] == 0 && info[3] == CANARY &&
           info[4] == 0 && info[5] == 0 && info[6] == 0 && info[7] == CANARY;
}

fn child_signal() -> i32 {
    let mask: u64[1] = [(1 as u64) << (SIGNAL - 1)];
    let fd = call(knix_abi::SYS_SIGNALFD4, 0xffffffffffffffff, addr(bytes_of(mask)), 8);
    if fd < 0 { return 161; }
    var record: u32[32] = [0; 32];
    if call(knix_abi::SYS_READ, fd as u64, addr(bytes_of(record)), 128) != 128 { return 162; }
    let value = ((record[13] as u64) << 32) | record[12];
    return if record[0] == SIGNAL && record[2] == 0xffffffff && value == PAYLOAD { 42 } else { 163 };
}

fn lifecycle() -> i32 {
    let child = call(knix_abi::SYS_FORK);
    if child == 0 {
        call(knix_abi::SYS_EXIT_GROUP, child_signal() as u64);
        return 164;
    }
    if child < 0 { return 165; }
    let pid = child as u64;
    let uid = call(knix_abi::SYS_GETUID) as u64;
    let opened = call(knix_abi::SYS_PIDFD_OPEN, pid, NONBLOCK);
    if opened < 0 || call(knix_abi::SYS_SETPGID, pid, pid) != 0 { return 166; }
    let fd = opened as u64;
    let alias = call(knix_abi::SYS_DUP, fd);
    var words: u64[32] = [0; 32];
    let result = addr(bytes_of(words));
    if alias < 0 || call(knix_abi::SYS_FCNTL, fd, 1) != 1 || call(knix_abi::SYS_FCNTL, alias as u64, 1) != 0 ||
       call(knix_abi::SYS_FCNTL, fd, 3) != 0x802 || call(knix_abi::SYS_FSTAT, fd, result) != 0 ||
       words[3] != 0x1c0 || (words[4] & 0xffffffff) != 0 { return 167; }
    let inode = words[1];
    if poll(fd, 0) != 0 || call(knix_abi::SYS_FSTATFS, fd, result) != 0 || words[0] != knix_statfs::PIDFS ||
       call(knix_abi::SYS_READ, fd, result, 8) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_LSEEK, fd, 0, 0) != knix_abi::ERR_SPIPE ||
       call(knix_abi::SYS_PIDFD_OPEN, pid, 1) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_PIDFD_OPEN, 0, 0) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_PIDFD_SEND_SIGNAL, 1, 0) != knix_abi::ERR_BADF ||
       call(knix_abi::SYS_PIDFD_SEND_SIGNAL, fd, 0, 0, 3) != knix_abi::ERR_INVAL { return 168; }
    var info: u32[32] = [CANARY; 32];
    if waitid(abi::P_PIDFD, fd, abi::WEXITED, info) != knix_abi::ERR_AGAIN || !empty_info(info) ||
       waitid(abi::P_PIDFD, fd, abi::WEXITED | abi::WNOHANG, info) != 0 || !empty_info(info) ||
       waitid(abi::P_PIDFD, 1, abi::WEXITED, info) != knix_abi::ERR_BADF ||
       waitid(abi::P_PID, pid, abi::WNOHANG, info) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_WAITID, 99, 0, 1, abi::WEXITED) != knix_abi::ERR_FAULT { return 169; }
    if call(knix_abi::SYS_PIDFD_SEND_SIGNAL, fd, 19) != 0 ||
       waitid(abi::P_PGID, pid, abi::WSTOPPED | abi::WNOWAIT, info) != 0 ||
       !matches(info, pid, uid, abi::CLD_STOPPED, 19) ||
       waitid(abi::P_PID, pid, abi::WSTOPPED, info) != 0 ||
       call(knix_abi::SYS_PIDFD_SEND_SIGNAL, fd, 18, 0, abi::PIDFD_SIGNAL_PROCESS_GROUP) != 0 ||
       waitid(abi::P_PID, pid, abi::WCONTINUED, info) != 0 || !matches(info, pid, uid, abi::CLD_CONTINUED, 18) { return 170; }
    let epoll = call(knix_abi::SYS_EPOLL_CREATE1);
    let watch: u32[3] = [1 | knix_ready_abi::EPOLL_EDGE, 0xabcdef01, 0x23456789];
    if epoll < 0 || call(knix_abi::SYS_EPOLL_CTL, epoll as u64, knix_ready_abi::EPOLL_CTL_ADD, fd,
                         addr(bytes_of(watch))) != 0 { return 171; }
    var signal_info: u64[16] = [0; 16];
    signal_info[0] = SIGNAL;
    signal_info[2] = (uid << 32) | (call(knix_abi::SYS_GETPID) as u64);
    signal_info[3] = PAYLOAD;
    let queued = addr(bytes_of(signal_info));
    if call(knix_abi::SYS_PIDFD_SEND_SIGNAL, fd, SIGNAL + 1, queued) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_PIDFD_SEND_SIGNAL, fd, SIGNAL, queued) != knix_abi::ERR_PERM { return 172; }
    signal_info[1] = 0xffffffff;
    var event: u32[3] = [0; 3];
    let event_at = addr(bytes_of(event));
    if call(knix_abi::SYS_PIDFD_SEND_SIGNAL, fd, SIGNAL, queued) != 0 ||
       call(knix_abi::SYS_EPOLL_WAIT, epoll as u64, event_at, 1, 1000) != 1 ||
       event[0] != 1 || event[1] != watch[1] || event[2] != watch[2] || poll(alias as u64, 0) != 0x41 { return 173; }
    let zombie = call(knix_abi::SYS_PIDFD_OPEN, pid);
    if zombie < 0 || call(knix_abi::SYS_FSTAT, zombie as u64, result) != 0 || words[1] != inode ||
       waitid(abi::P_PIDFD, fd, abi::WEXITED | abi::WNOWAIT, info, result) != 0 ||
       !matches(info, pid, uid, abi::CLD_EXITED, 42) ||
       waitid(abi::P_ALL, 0xffffffff, abi::WEXITED | abi::WNOWAIT, info) != 0 ||
       !matches(info, pid, uid, abi::CLD_EXITED, 42) { return 174; }
    if call(knix_abi::SYS_WAITID, abi::P_PIDFD, fd, 1, abi::WEXITED) != knix_abi::ERR_FAULT ||
       poll(fd, 0) != 0x51 || poll(zombie as u64, 0) != 0x51 ||
       call(knix_abi::SYS_EPOLL_WAIT, epoll as u64, event_at, 1, 1000) != 1 || event[0] != 0x11 ||
       call(knix_abi::SYS_PIDFD_SEND_SIGNAL, alias as u64, 0) != knix_abi::ERR_SRCH ||
       call(knix_abi::SYS_PIDFD_OPEN, pid, 0) != knix_abi::ERR_SRCH ||
       waitid(abi::P_PIDFD, fd, abi::WEXITED, info) != knix_abi::ERR_CHILD || !empty_info(info) { return 175; }
    if call(knix_abi::SYS_CLOSE, epoll as u64) != 0 || call(knix_abi::SYS_CLOSE, fd) != 0 ||
       call(knix_abi::SYS_CLOSE, alias as u64) != 0 || call(knix_abi::SYS_CLOSE, zombie as u64) != 0 { return 176; }
    return 0;
}

fn thread_descriptor() -> i32 {
    let state = knix_pthread::knix_fixture_thread_state();
    knix_pthread::knix_fixture_write_word(state, 0);
    var thread: u64 = 0;
    if !knix_pthread::create(thread, state) { return 180; }
    var tid = knix_pthread::knix_fixture_read_word(state);
    while tid == 0 {
        call(knix_abi::SYS_SCHED_YIELD);
        tid = knix_pthread::knix_fixture_read_word(state);
    }
    let opened = call(knix_abi::SYS_PIDFD_OPEN, tid, abi::PIDFD_THREAD);
    if opened < 0 || call(knix_abi::SYS_PIDFD_OPEN, tid, 0) != knix_abi::ERR_NOENT { return 181; }
    let fd = opened as u64;
    var info: u32[32] = [CANARY; 32];
    if poll(fd, 0) != 0 || call(knix_abi::SYS_FCNTL, fd, 3) != 0x82 ||
       waitid(abi::P_PIDFD, fd, abi::WEXITED | abi::WNOHANG, info) != knix_abi::ERR_CHILD ||
       call(knix_abi::SYS_PIDFD_SEND_SIGNAL, fd, 0, 0, abi::PIDFD_SIGNAL_THREAD_GROUP) != 0 ||
       call(knix_abi::SYS_PIDFD_SEND_SIGNAL, fd, 0, 0, abi::PIDFD_SIGNAL_PROCESS_GROUP) != knix_abi::ERR_SRCH ||
       call(knix_abi::SYS_PIDFD_SEND_SIGNAL, fd, SIGNAL) != 0 { return 182; }
    var value: u64 = 0;
    if knix_pthread::pthread_join(thread, value) != 0 || value != 0 || !wait_thread_reaped(fd) ||
       call(knix_abi::SYS_PIDFD_SEND_SIGNAL, fd, 0) != knix_abi::ERR_SRCH ||
       call(knix_abi::SYS_CLOSE, fd) != 0 { return 183; }
    return 0;
}

fn auto_reap() -> i32 {
    let ignored: u64[4] = [1, 0, 0, 0];
    if call(knix_abi::SYS_RT_SIGACTION, 17, addr(bytes_of(ignored)), 0, 8) != 0 { return 190; }
    let child = call(knix_abi::SYS_FORK);
    if child == 0 {
        let timeout: u64[2] = [0, 100_000_000];
        call(knix_abi::SYS_NANOSLEEP, addr(bytes_of(timeout)));
        call(knix_abi::SYS_EXIT_GROUP, 0);
        return 191;
    }
    if child < 0 { return 192; }
    let opened = call(knix_abi::SYS_PIDFD_OPEN, child as u64, 0);
    if opened < 0 { return 193; }
    let fd = opened as u64;
    var info: u32[32] = [CANARY; 32];
    if waitid(abi::P_PIDFD, fd, abi::WEXITED, info) != knix_abi::ERR_CHILD || !empty_info(info) ||
       poll(fd, 1000) != 0x51 || call(knix_abi::SYS_CLOSE, fd) != 0 { return 194; }
    return 0;
}

export fn knix_fixture_main() -> i32 {
    if !mask_signal() { return 160; }
    let process = lifecycle();
    if process != 0 { return process; }
    let thread = thread_descriptor();
    return if thread == 0 { auto_reap() } else { thread };
}
