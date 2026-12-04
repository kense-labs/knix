import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_statfs;
import knix_core.shim.linux_x86_64.readiness;
import knix_core.shim.linux_x86_64.syscall;

let NONBLOCK: u64 = 0x800;
let CLOEXEC: u64 = 0x80000;
let SET_TICKS: u64 = 0x40085400;
let SECOND: u64 = 1_000_000_000;

fn address(bytes: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(bytes); }

fn call(number: u64, a: u64 = 0, b: u64 = 0, c: u64 = 0, d: u64 = 0, e: u64 = 0) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(number as u32, a, b, c, d, e, 0);
}

fn set_time(fd: u64, value: u64, interval: u64 = 0, flags: u64 = 0, old: u64 = 0) -> i64 {
    let data: u64[4] = [interval / SECOND, interval % SECOND, value / SECOND, value % SECOND];
    return call(knix_abi::SYS_TIMERFD_SETTIME, fd, flags, address(bytes_of(data)), old);
}

fn sleep(ms: u64) -> bool {
    let timeout: u64[2] = [ms / 1000, (ms % 1000) * 1_000_000];
    return call(knix_abi::SYS_NANOSLEEP, address(bytes_of(timeout))) == 0;
}

fn read_ticks(fd: u64) -> i64 {
    var ticks: u64[2] = [0; 2];
    let result = call(knix_abi::SYS_READ, fd, address(bytes_of(ticks)), 16);
    return if result == 8 && ticks[1] == 0 { ticks[0] as i64 } else { result };
}

fn poll_read(fd: u64, timeout: u64) -> i64 {
    var state: u32[2] = [fd as u32, 0x145];
    let result = call(knix_abi::SYS_POLL, address(bytes_of(state)), 1, timeout);
    return if result == 1 && state[1] != 0x10145 { -1 } else { result };
}

fn descriptor_calls() -> i32 {
    let opened = call(knix_abi::SYS_TIMERFD_CREATE, 1, CLOEXEC | NONBLOCK);
    if opened < 0 || call(knix_abi::SYS_TIMERFD_CREATE, 1, 2) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_TIMERFD_CREATE, 4, 0) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_TIMERFD_CREATE, 8, 0) != knix_abi::ERR_PERM { return 150; }
    let fd = opened as u64;
    var stat: u64[32] = [0; 32];
    let result = address(bytes_of(stat));
    if call(knix_abi::SYS_FCNTL, fd, 1) != 1 || call(knix_abi::SYS_FCNTL, fd, 3) != 0x802 ||
       call(knix_abi::SYS_FSTAT, fd, result) != 0 || stat[3] != 0x180 ||
       call(knix_abi::SYS_FSTATFS, fd, result) != 0 || stat[0] != knix_statfs::ANON_INODE_FS ||
       call(knix_abi::SYS_LSEEK, fd, 17, 4) != 0 || call(knix_abi::SYS_WRITE, fd, result, 8) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_PREAD64, fd, result, 8, 0) != knix_abi::ERR_SPIPE { return 151; }
    var time: u64[4] = [1; 4];
    let clock = address(bytes_of(time));
    if read_ticks(fd) != knix_abi::ERR_AGAIN || call(knix_abi::SYS_READ, fd, result, 7) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_TIMERFD_GETTIME, fd, clock) != 0 || time[0] + time[1] + time[2] + time[3] != 0 ||
       call(knix_abi::SYS_TIMERFD_GETTIME, 0x7fffffff, 1) != knix_abi::ERR_BADF ||
       call(knix_abi::SYS_TIMERFD_SETTIME, fd, 4, 1, 0) != knix_abi::ERR_FAULT ||
       set_time(fd, 10, 0, 4) != knix_abi::ERR_INVAL || set_time(1, 10) != knix_abi::ERR_INVAL ||
       set_time(0x7fffffff, 10) != knix_abi::ERR_BADF { return 152; }
    let invalid: u64[4] = [0, 0, 0, SECOND];
    if call(knix_abi::SYS_TIMERFD_SETTIME, 0x7fffffff, 0, address(bytes_of(invalid))) != knix_abi::ERR_INVAL ||
       set_time(fd, 35_000_000, 0, 0, 1) != knix_abi::ERR_FAULT ||
       poll_read(fd, 1000) != 1 || read_ticks(fd) != 1 || poll_read(fd, 0) != 0 ||
       call(knix_abi::SYS_TIMERFD_GETTIME, fd, 1) != knix_abi::ERR_FAULT { return 153; }
    let ticks: u64[1] = [19];
    let empty: u64[1] = [0];
    let partial: u64[4] = [result, 4, 1, 4];
    if call(knix_abi::SYS_IOCTL, fd, SET_TICKS, 1) != knix_abi::ERR_FAULT ||
       call(knix_abi::SYS_IOCTL, fd, SET_TICKS, address(bytes_of(empty))) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_IOCTL, fd, SET_TICKS, address(bytes_of(ticks))) != 0 ||
       call(knix_abi::SYS_READV, fd, address(bytes_of(partial)), 2) != 4 || (stat[0] & 0xffffffff) != 19 ||
       call(knix_abi::SYS_READV, fd, 0, 0) != 0 || read_ticks(fd) != knix_abi::ERR_AGAIN { return 154; }
    return if call(knix_abi::SYS_CLOSE, fd) == 0 { 0 } else { 155 };
}

fn next_event(epfd: u64, timeout: u64) -> i64 {
    var event: u32[3] = [0; 3];
    let result = call(knix_abi::SYS_EPOLL_WAIT, epfd, address(bytes_of(event)), 1, timeout);
    return if result == 1 && (event[0] != 1 || event[1] != 0xabcdef01 || event[2] != 0x12345678) { -1 } else { result };
}

fn periodic() -> i32 {
    let opened = call(knix_abi::SYS_TIMERFD_CREATE, 1, NONBLOCK);
    let poll = call(knix_abi::SYS_EPOLL_CREATE1);
    if opened < 0 || poll < 0 { return 160; }
    let fd = opened as u64;
    let epfd = poll as u64;
    let interest: u32[3] = [1 | knix_ready_abi::EPOLL_EDGE, 0xabcdef01, 0x12345678];
    let interval: u64 = 30_000_000;
    if call(knix_abi::SYS_EPOLL_CTL, epfd, knix_ready_abi::EPOLL_CTL_ADD, fd, address(bytes_of(interest))) != 0 ||
       set_time(fd, interval, interval) != 0 || next_event(epfd, 1000) != 1 ||
       !sleep(110) || next_event(epfd, 0) != 0 || poll_read(fd, 0) != 1 { return 161; }
    var time: u64[4] = [0; 4];
    let clock = address(bytes_of(time));
    if call(knix_abi::SYS_TIMERFD_GETTIME, fd, clock) != 0 || time[0] != 0 || time[1] != interval ||
       time[2] != 0 || time[3] > interval || next_event(epfd, 1000) != 1 { return 162; }
    var ticks: u64[2] = [0; 2];
    let target = address(bytes_of(ticks));
    let scatter: u64[4] = [target, 3, target + 3, 13];
    if call(knix_abi::SYS_READV, fd, address(bytes_of(scatter)), 2) != 8 || ticks[0] < 4 || ticks[1] != 0 ||
       next_event(epfd, 1000) != 1 { return 163; }
    if set_time(fd, 0, 0, 0, clock) != 0 || time[0] != 0 || time[1] != interval ||
       time[3] > interval || read_ticks(fd) != knix_abi::ERR_AGAIN ||
       call(knix_abi::SYS_CLOSE, epfd) != 0 || call(knix_abi::SYS_CLOSE, fd) != 0 { return 164; }
    return 0;
}

fn waited(child: i64) -> bool {
    if child < 0 { return false; }
    var status: u32[1] = [0xffffffff];
    return call(knix_abi::SYS_WAIT4, child as u64, address(bytes_of(status))) == child && status[0] == 0;
}

fn inherited() -> i32 {
    let opened = call(knix_abi::SYS_TIMERFD_CREATE, 1, 0);
    if opened < 0 { return 170; }
    let fd = opened as u64;
    let alias = call(knix_abi::SYS_DUP, fd);
    if alias < 0 { return 171; }
    let child = call(knix_abi::SYS_FORK);
    if child == 0 {
        let armed = call(knix_abi::SYS_CLOSE, alias as u64) == 0 && sleep(50) && set_time(fd, 25_000_000) == 0;
        call(knix_abi::SYS_EXIT_GROUP, if armed { 0 } else { 1 });
        return 172;
    }
    if child < 0 || call(knix_abi::SYS_CLOSE, fd) != 0 || read_ticks(alias as u64) != 1 ||
       !waited(child) || call(knix_abi::SYS_CLOSE, alias as u64) != 0 { return 173; }
    return 0;
}

fn absolute(clock: u64, flags: u64) -> bool {
    let opened = call(knix_abi::SYS_TIMERFD_CREATE, clock, NONBLOCK);
    if opened < 0 { return false; }
    let fd = opened as u64;
    var now: u64[2] = [0; 2];
    if call(knix_abi::SYS_CLOCK_GETTIME, clock, address(bytes_of(now))) != 0 { return false; }
    let deadline = now[0] * SECOND + now[1] + 40_000_000;
    var read_set: u64[1] = [(1 as u64) << fd];
    var write_set: u64[1] = [read_set[0]];
    if set_time(fd, deadline, 0, flags) != 0 { return false; }
    let timeout: u64[2] = [1, 0];
    return call(knix_abi::SYS_SELECT, fd + 1, address(bytes_of(read_set)), address(bytes_of(write_set)), 0,
                address(bytes_of(timeout))) == 1 && read_set[0] == ((1 as u64) << fd) &&
           write_set[0] == 0 && read_ticks(fd) == 1 && call(knix_abi::SYS_CLOSE, fd) == 0;
}

export fn knix_fixture_main() -> i32 {
    let calls = descriptor_calls();
    if calls != 0 { return calls; }
    let intervals = periodic();
    if intervals != 0 { return intervals; }
    let shared = inherited();
    if shared != 0 { return shared; }
    if !absolute(7, 1) { return 180; }
    return if absolute(0, 3) { 0 } else { 181 };
}
