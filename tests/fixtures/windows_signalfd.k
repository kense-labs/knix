import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_x86_64.readiness;
import knix_core.shim.linux_x86_64.syscall;

let FIRST: u64 = 35;
let SECOND: u64 = 36;
let NONBLOCK: u64 = 0x800;
let CLOEXEC: u64 = 0x80000;
let NEW_FD: u64 = 0xffffffffffffffff;
let VALUE: u64 = 0x12345678abcdef01;
let RECORD: u64 = 128;

fn address(bytes: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(bytes); }

fn call(number: u64, a: u64 = 0, b: u64 = 0, c: u64 = 0, d: u64 = 0, e: u64 = 0) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(number as u32, a, b, c, d, e, 0);
}

fn mask(number: u64) -> u64 { return (1 as u64) << (number - 1); }

fn configure(fd: u64, bits: u64, flags: u64) -> i64 {
    let input: u64[1] = [bits];
    return call(knix_abi::SYS_SIGNALFD4, fd, address(bytes_of(input)), 8, flags);
}

fn enqueue(pid: u64, tid: u64, uid: u64, number: u64, value: u64) -> i64 {
    let info: u64[16] = [number, 0xffffffff, (uid << 32) | pid, value, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let pointer = address(bytes_of(info));
    if tid == 0 { return call(knix_abi::SYS_RT_SIGQUEUEINFO, pid, number, pointer); }
    return call(knix_abi::SYS_RT_TGSIGQUEUEINFO, pid, tid, number, pointer);
}

fn packed_value(words: const u32[:]) -> u64 { return ((words[13] as u64) << 32) | words[12]; }

fn child_status(child: i64) -> i32 {
    if child < 0 { return 189; }
    var status: u32[1] = [0xffffffff];
    if call(knix_abi::SYS_WAIT4, child as u64, address(bytes_of(status))) != child || (status[0] & 0xff) != 0 { return 189; }
    return (status[0] >> 8) as i32;
}

fn exit_child(status: i32) -> i32 {
    call(knix_abi::SYS_EXIT_GROUP, status as u64);
    return status;
}

fn poll_read(fd: u64, timeout: u64) -> i64 {
    var poll: u32[2] = [fd as u32, 5];
    let result = call(knix_abi::SYS_POLL, address(bytes_of(poll)), 1, timeout);
    if result == 1 && poll[1] != 0x10005 { return -1; }
    return result;
}

fn epoll_control(epfd: u64, operation: u64, fd: u64, events: u32) -> i64 {
    let data: u32[3] = [events, 0x12345678, 0xfedcba98];
    return call(knix_abi::SYS_EPOLL_CTL, epfd, operation, fd, address(bytes_of(data)));
}

fn epoll_read(epfd: u64, timeout: u64) -> i64 {
    var data: u32[3] = [0; 3];
    let result = call(knix_abi::SYS_EPOLL_WAIT, epfd, address(bytes_of(data)), 1, timeout);
    if result == 1 && (data[0] != 1 || data[1] != 0x12345678 || data[2] != 0xfedcba98) { return -1; }
    return result;
}

fn basic(pid: u64, tid: u64, uid: u64) -> i32 {
    let opened = configure(NEW_FD, mask(FIRST), CLOEXEC | NONBLOCK);
    if opened < 0 { return 150; }
    let fd = opened as u64;
    let duplicate = call(knix_abi::SYS_DUP, fd);
    if duplicate < 0 { return 151; }
    let alias = duplicate as u64;
    var record: u32[64] = [0; 64];
    let output = address(bytes_of(record));
    if call(knix_abi::SYS_FCNTL, fd, 1) != 1 || call(knix_abi::SYS_FCNTL, alias, 1) != 0 ||
       call(knix_abi::SYS_FCNTL, fd, 3) != 0x802 || call(knix_abi::SYS_READ, fd, output, 127) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_READ, fd, output, RECORD) != knix_abi::ERR_AGAIN || call(knix_abi::SYS_READV, fd, 0, 0) != 0 { return 152; }
    if configure(NEW_FD, mask(FIRST), 1) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_SIGNALFD4, NEW_FD, 1, 4) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_SIGNALFD4, NEW_FD, 1, 8) != knix_abi::ERR_FAULT ||
       configure(0x7fffffff, mask(FIRST), 0) != knix_abi::ERR_BADF { return 153; }
    if call(knix_abi::SYS_LSEEK, fd, 19, 4) != 0 || call(knix_abi::SYS_FSYNC, fd) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_WRITE, fd, output, 0) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_PREAD64, fd, output, RECORD, 0) != knix_abi::ERR_SPIPE ||
       call(knix_abi::SYS_PWRITE64, fd, output, RECORD, 0) != knix_abi::ERR_SPIPE { return 154; }
    if configure(alias, mask(FIRST) | mask(SECOND), CLOEXEC) != duplicate || call(knix_abi::SYS_FCNTL, alias, 1) != 0 ||
       enqueue(pid, 0, uid, FIRST, VALUE) != 0 || enqueue(pid, tid, uid, SECOND, VALUE + 1) != 0 { return 155; }
    var read_set: u64[1] = [(1 as u64) << fd];
    var write_set: u64[1] = [read_set[0]];
    let immediate: u64[2] = [0, 0];
    if call(knix_abi::SYS_SELECT, fd + 1, address(bytes_of(read_set)), address(bytes_of(write_set)), 0,
            address(bytes_of(immediate))) != 1 || read_set[0] != ((1 as u64) << fd) || write_set[0] != 0 ||
       poll_read(alias, 0) != 1 { return 156; }
    let spans: u64[6] = [output, 17, output + 17, 113, output + 130, 126];
    if call(knix_abi::SYS_READV, fd, address(bytes_of(spans)), 3) != 256 ||
       record[0] != SECOND || record[2] != 0xffffffff || record[3] != pid || record[4] != uid ||
       record[11] != ((VALUE + 1) & 0xffffffff) || packed_value(record[..32]) != VALUE + 1 ||
       record[32] != FIRST || packed_value(record[32..]) != VALUE || record[63] != 0 { return 157; }
    if enqueue(pid, 0, uid, FIRST, VALUE) != 0 || call(knix_abi::SYS_READ, alias, 1, RECORD) != knix_abi::ERR_FAULT ||
       poll_read(fd, 0) != 0 || call(knix_abi::SYS_READ, fd, output, RECORD) != knix_abi::ERR_AGAIN { return 158; }
    if call(knix_abi::SYS_CLOSE, fd) != 0 || call(knix_abi::SYS_CLOSE, alias) != 0 { return 159; }
    return 0;
}

fn event_sets(pid: u64, uid: u64) -> i32 {
    let opened = configure(NEW_FD, mask(FIRST), NONBLOCK);
    let created = call(knix_abi::SYS_EPOLL_CREATE1);
    let nested = call(knix_abi::SYS_EPOLL_CREATE1);
    if opened < 0 || created < 0 || nested < 0 { return 160; }
    let fd = opened as u64;
    let epfd = created as u64;
    let outer = nested as u64;
    let add = knix_ready_abi::EPOLL_CTL_ADD;
    let modify = knix_ready_abi::EPOLL_CTL_MOD;
    let remove = knix_ready_abi::EPOLL_CTL_DEL;
    if epoll_control(epfd, add, fd, 1) != 0 || epoll_control(outer, add, epfd, 1) != 0 || epoll_read(outer, 0) != 0 ||
       enqueue(pid, 0, uid, FIRST, VALUE) != 0 || poll_read(outer, 0) != 1 ||
       epoll_read(outer, 0) != 1 || epoll_read(epfd, 0) != 1 || epoll_read(epfd, 0) != 1 { return 161; }
    let edge = 1 | knix_ready_abi::EPOLL_EDGE;
    if epoll_control(epfd, modify, fd, edge) != 0 || epoll_read(epfd, 0) != 1 || epoll_read(epfd, 0) != 0 ||
       enqueue(pid, 0, uid, FIRST, VALUE + 1) != 0 || epoll_read(epfd, 0) != 1 || epoll_read(epfd, 0) != 0 { return 162; }
    let oneshot = 1 | knix_ready_abi::EPOLL_ONESHOT;
    if epoll_control(epfd, modify, fd, oneshot) != 0 || epoll_read(epfd, 0) != 1 || epoll_read(epfd, 0) != 0 ||
       epoll_control(epfd, modify, fd, oneshot) != 0 || epoll_read(epfd, 0) != 1 { return 163; }
    var record: u32[64] = [0; 64];
    let output = address(bytes_of(record));
    if call(knix_abi::SYS_READ, fd, output, 256) != 256 || epoll_read(outer, 0) != 0 ||
       epoll_control(epfd, modify, fd, 1) != 0 { return 164; }
    let child = call(knix_abi::SYS_FORK);
    if child == 0 {
        let own_pid = call(knix_abi::SYS_GETPID) as u64;
        if configure(fd, mask(SECOND), 0) != opened || enqueue(own_pid, 0, uid, SECOND, VALUE) != 0 { return exit_child(180); }
        if poll_read(fd, 0) != 1 || epoll_read(epfd, 0) != 0 { return exit_child(181); }
        if epoll_control(epfd, remove, fd, 0) != 0 || epoll_control(epfd, add, fd, 1) != 0 ||
           epoll_read(epfd, 0) != 1 { return exit_child(182); }
        if call(knix_abi::SYS_READ, fd, output, RECORD) != 128 || record[0] != SECOND { return exit_child(183); }
        return exit_child(0);
    }
    let status = child_status(child);
    if status != 0 { return status; }
    // The child queued a level-triggered event before exiting. Only that event can still be sampled.
    if enqueue(pid, 0, uid, SECOND, VALUE) != 0 || poll_read(fd, 0) != 1 || epoll_read(epfd, 0) != 1 ||
       call(knix_abi::SYS_READ, fd, output, RECORD) != 128 || record[0] != SECOND { return 167; }
    if epoll_read(epfd, 0) != 0 || enqueue(pid, 0, uid, SECOND, VALUE) != 0 || epoll_read(epfd, 0) != 0 ||
       call(knix_abi::SYS_READ, fd, output, RECORD) != 128 || record[0] != SECOND { return 169; }
    if call(knix_abi::SYS_CLOSE, outer) != 0 || call(knix_abi::SYS_CLOSE, epfd) != 0 || call(knix_abi::SYS_CLOSE, fd) != 0 { return 168; }
    return 0;
}

fn blocking(pid: u64) -> i32 {
    let bits: u64[1] = [mask(FIRST)];
    let opened = call(knix_abi::SYS_SIGNALFD, NEW_FD, address(bytes_of(bits)), 8);
    if opened < 0 { return 170; }
    let fd = opened as u64;
    let child = call(knix_abi::SYS_FORK);
    if child == 0 {
        let delay: u64[2] = [0, 50_000_000];
        let status: i32 = if call(knix_abi::SYS_NANOSLEEP, address(bytes_of(delay))) == 0 &&
                             call(knix_abi::SYS_KILL, pid, FIRST) == 0 { 0 } else { 171 };
        return exit_child(status);
    }
    if child < 0 { return 172; }
    var record: u32[32] = [0; 32];
    let output = address(bytes_of(record));
    if call(knix_abi::SYS_READ, fd, output, RECORD) != 128 || record[0] != FIRST || record[2] != 0 ||
       record[3] != child || child_status(child) != 0 { return 173; }
    let epoll = call(knix_abi::SYS_EPOLL_CREATE1);
    if epoll < 0 || epoll_control(epoll as u64, knix_ready_abi::EPOLL_CTL_ADD, fd, 1) != 0 { return 174; }
    let event: u64[8] = [VALUE, FIRST, 0, 0, 0, 0, 0, 0];
    var timer: i32[1] = [-1];
    if call(knix_abi::SYS_TIMER_CREATE, 1, address(bytes_of(event)), address(bytes_of(timer))) != 0 { return 175; }
    let id = timer[0] as u64;
    let expiration: u64[4] = [0, 0, 0, 40_000_000];
    if call(knix_abi::SYS_TIMER_SETTIME, id, 0, address(bytes_of(expiration))) != 0 || epoll_read(epoll as u64, 1000) != 1 ||
       call(knix_abi::SYS_READ, fd, output, RECORD) != 128 || record[0] != FIRST || record[2] != 0xfffffffe ||
       record[6] != id || record[8] != 0 || packed_value(record[..]) != VALUE ||
       call(knix_abi::SYS_TIMER_DELETE, id) != 0 { return 176; }
    return 0;
}

export fn knix_fixture_main() -> i32 {
    let bits: u64[1] = [mask(FIRST) | mask(SECOND)];
    if call(knix_abi::SYS_RT_SIGPROCMASK, 0, address(bytes_of(bits)), 0, 8) != 0 { return 149; }
    let pid = call(knix_abi::SYS_GETPID) as u64;
    let tid = call(knix_abi::SYS_GETTID) as u64;
    let uid = call(knix_abi::SYS_GETUID) as u64;
    let checked = basic(pid, tid, uid);
    if checked != 0 { return checked; }
    let watched = event_sets(pid, uid);
    if watched != 0 { return watched; }
    return blocking(pid);
}
