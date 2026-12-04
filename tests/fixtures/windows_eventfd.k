import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_statfs;
import knix_core.shim.linux_x86_64.readiness;
import knix_core.shim.linux_x86_64.syscall;

let NONBLOCK: u64 = 0x800;
let CLOEXEC: u64 = 0x80000;
let SEMAPHORE: u64 = 1;
let RESERVED: u64 = 0xffffffffffffffff;
let MAX_COUNT: u64 = RESERVED - 1;
let WORD: u64 = 8;

fn address(bytes: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(bytes); }

fn call(number: u64, a: u64 = 0, b: u64 = 0, c: u64 = 0, d: u64 = 0, e: u64 = 0, f: u64 = 0) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(number as u32, a, b, c, d, e, f);
}

fn write_value(fd: u64, value: u64) -> i64 {
    let input: u64[1] = [value];
    return call(knix_abi::SYS_WRITE, fd, address(bytes_of(input)), WORD);
}

fn read_value(fd: u64, value: u64) -> bool {
    var output: u64[2] = [0; 2];
    return call(knix_abi::SYS_READ, fd, address(bytes_of(output)), 16) == 8 && output[0] == value && output[1] == 0;
}

fn descriptors() -> i32 {
    let opened = call(knix_abi::SYS_EVENTFD2, 0x100000002, CLOEXEC | NONBLOCK | SEMAPHORE);
    if opened < 0 || call(knix_abi::SYS_EVENTFD2, 0, 2) != knix_abi::ERR_INVAL { return 150; }
    let fd = opened as u64;
    let duplicated = call(knix_abi::SYS_DUP, fd);
    if duplicated < 0 { return 151; }
    let alias = duplicated as u64;
    if call(knix_abi::SYS_FCNTL, fd, 1) != 1 || call(knix_abi::SYS_FCNTL, alias, 1) != 0 ||
       call(knix_abi::SYS_FCNTL, alias, 3) != 0x802 || !read_value(fd, 1) || !read_value(alias, 1) { return 152; }
    var output: u64[32] = [0; 32];
    let target = address(bytes_of(output));
    if call(knix_abi::SYS_READ, fd, target, WORD) != knix_abi::ERR_AGAIN ||
       call(knix_abi::SYS_READ, fd, target, 7) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_WRITE, fd, target, 9) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_WRITE, fd, 1, WORD) != knix_abi::ERR_FAULT ||
       write_value(fd, RESERVED) != knix_abi::ERR_INVAL { return 153; }
    if write_value(fd, MAX_COUNT) != 8 || write_value(alias, 0) != 8 || write_value(fd, 1) != knix_abi::ERR_AGAIN ||
       !read_value(alias, 1) || write_value(alias, 1) != 8 { return 154; }
    if call(knix_abi::SYS_LSEEK, fd, 37, 4) != 0 || call(knix_abi::SYS_PREAD64, fd, target, WORD, 0) != knix_abi::ERR_SPIPE ||
       call(knix_abi::SYS_PWRITE64, fd, target, WORD, 0) != knix_abi::ERR_SPIPE ||
       call(knix_abi::SYS_FSYNC, fd) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_FSTAT, fd, target) != 0 || output[3] != 0x180 || (output[4] & 0xffffffff) != 0 ||
       call(knix_abi::SYS_FSTATFS, fd, target) != 0 || output[0] != knix_statfs::ANON_INODE_FS { return 155; }
    let zero: i32[1] = [0];
    if call(knix_abi::SYS_IOCTL, fd, 0x5421, address(bytes_of(zero))) != 0 || call(knix_abi::SYS_FCNTL, alias, 3) != 2 ||
       call(knix_abi::SYS_IOCTL, fd, 0x541b, target) != knix_abi::ERR_NOTTY ||
       call(knix_abi::SYS_IOCTL, fd, 0x5421, 1) != knix_abi::ERR_FAULT ||
       call(knix_abi::SYS_FCNTL, alias, 4, NONBLOCK) != 0 || call(knix_abi::SYS_FCNTL, fd, 3) != 0x802 ||
       call(knix_abi::SYS_IOCTL, fd, 0x5450) != 0 || call(knix_abi::SYS_FCNTL, fd, 1) != 0 ||
       call(knix_abi::SYS_IOCTL, alias, 0x5451) != 0 || call(knix_abi::SYS_FCNTL, alias, 1) != 1 { return 156; }
    if call(knix_abi::SYS_CLOSE, fd) != 0 || call(knix_abi::SYS_CLOSE, alias) != 0 { return 157; }
    let reused = call(knix_abi::SYS_EVENTFD2, 3, NONBLOCK);
    if reused < 0 || !read_value(reused as u64, 3) || call(knix_abi::SYS_CLOSE, reused as u64) != 0 { return 158; }
    return 0;
}

fn vector_io() -> i32 {
    let opened = call(knix_abi::SYS_EVENTFD2, 0, NONBLOCK);
    if opened < 0 { return 160; }
    let fd = opened as u64;
    let values: u64[2] = [0x0102030405060708, 2];
    let pointer = address(bytes_of(values));
    let words: u64[4] = [pointer, WORD, pointer + WORD, WORD];
    let split: u64[4] = [pointer, 4, pointer + 4, 4];
    let prefix: u64[4] = [pointer, WORD, pointer + WORD, 1];
    let bad_range: u64[4] = [pointer, WORD, RESERVED, WORD];
    let bad_page: u64[4] = [pointer, WORD, 1, WORD];
    var output: u64[2] = [0; 2];
    let target = address(bytes_of(output));
    let scatter: u64[4] = [target, 3, target + 3, 13];
    if call(knix_abi::SYS_WRITEV, fd, 0, 0) != 0 || call(knix_abi::SYS_READV, fd, 0, 0) != 0 ||
       call(knix_abi::SYS_WRITEV, fd, address(bytes_of(split)), 2) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_WRITEV, fd, address(bytes_of(bad_range)), 2) != knix_abi::ERR_FAULT ||
       call(knix_abi::SYS_READ, fd, target, WORD) != knix_abi::ERR_AGAIN { return 161; }
    if call(knix_abi::SYS_WRITEV, fd, address(bytes_of(words)), 2) != 16 ||
       call(knix_abi::SYS_READV, fd, address(bytes_of(scatter)), 2) != 8 ||
       output[0] != values[0] + values[1] || output[1] != 0 ||
       call(knix_abi::SYS_WRITEV, fd, address(bytes_of(prefix)), 2) != 8 || !read_value(fd, values[0]) ||
       call(knix_abi::SYS_WRITEV, fd, address(bytes_of(bad_page)), 2) != 8 || !read_value(fd, values[0]) { return 162; }
    if write_value(fd, 23) != 8 || call(knix_abi::SYS_READ, fd, 1, WORD) != knix_abi::ERR_FAULT ||
       call(knix_abi::SYS_READV, fd, address(bytes_of(scatter)), 2) != knix_abi::ERR_AGAIN ||
       call(knix_abi::SYS_CLOSE, fd) != 0 { return 163; }
    return 0;
}

fn poll_events(fd: u64) -> i64 {
    var entry: u32[2] = [fd as u32, 0x145];
    let status = call(knix_abi::SYS_POLL, address(bytes_of(entry)), 1, 0);
    return if status >= 0 { entry[1] >> 16 } else { status };
}

fn watch(epfd: u64, op: u64, fd: u64, events: u32) -> i64 {
    let data: u32[3] = [events, 0xabcdef01, 0x12345678];
    return call(knix_abi::SYS_EPOLL_CTL, epfd, op, fd, address(bytes_of(data)));
}

fn next_event(epfd: u64, timeout: u64 = 0) -> i64 {
    var result: u32[3] = [0; 3];
    let count = call(knix_abi::SYS_EPOLL_WAIT, epfd, address(bytes_of(result)), 1, timeout);
    if count <= 0 { return count; }
    return if result[1] == 0xabcdef01 && result[2] == 0x12345678 { result[0] } else { -1 };
}

fn readiness() -> i32 {
    let opened = call(knix_abi::SYS_EVENTFD2, 0, NONBLOCK | SEMAPHORE);
    let created = call(knix_abi::SYS_EPOLL_CREATE1);
    let read_only = call(knix_abi::SYS_EPOLL_CREATE1);
    let nested = call(knix_abi::SYS_EPOLL_CREATE1);
    if opened < 0 || created < 0 || read_only < 0 || nested < 0 { return 170; }
    let fd = opened as u64;
    let epfd = created as u64;
    let reader = read_only as u64;
    let outer = nested as u64;
    let add = knix_ready_abi::EPOLL_CTL_ADD;
    let modify = knix_ready_abi::EPOLL_CTL_MOD;
    let edge = knix_ready_abi::EPOLL_EDGE;
    if watch(epfd, add, fd, edge | 5) != 0 || watch(reader, add, fd, edge | 1) != 0 ||
       watch(outer, add, epfd, 1) != 0 || next_event(outer) != 1 ||
       next_event(epfd) != 4 || next_event(epfd) != 0 || next_event(reader) != 0 || poll_events(fd) != 4 { return 171; }
    if write_value(fd, 0) != 8 || next_event(epfd) != 4 || next_event(reader) != 0 ||
       write_value(fd, 2) != 8 || next_event(epfd) != 5 || next_event(reader) != 1 ||
       !read_value(fd, 1) || next_event(epfd) != 5 || next_event(reader) != 0 { return 172; }
    var read_set: u64[1] = [(1 as u64) << fd];
    var write_set: u64[1] = [read_set[0]];
    let timeout: u64[2] = [0, 0];
    if call(knix_abi::SYS_SELECT, fd + 1, address(bytes_of(read_set)), address(bytes_of(write_set)), 0,
            address(bytes_of(timeout))) != 2 || read_set[0] != write_set[0] || read_set[0] != ((1 as u64) << fd) ||
       poll_events(fd) != 5 { return 173; }
    if write_value(fd, MAX_COUNT - 1) != 8 || poll_events(fd) != 1 || next_event(epfd) != 1 ||
       !read_value(fd, 1) || next_event(epfd) != 5 || poll_events(fd) != 5 { return 174; }
    let oneshot = knix_ready_abi::EPOLL_ONESHOT;
    if watch(epfd, modify, fd, oneshot | 1) != 0 || next_event(epfd) != 1 || next_event(epfd) != 0 ||
       watch(epfd, modify, fd, 1) != 0 || next_event(epfd) != 1 || next_event(epfd) != 1 { return 175; }
    if call(knix_abi::SYS_CLOSE, outer) != 0 || call(knix_abi::SYS_CLOSE, reader) != 0 ||
       call(knix_abi::SYS_CLOSE, epfd) != 0 || call(knix_abi::SYS_CLOSE, fd) != 0 { return 176; }
    return 0;
}

fn child_exit(passed: bool) -> i32 {
    call(knix_abi::SYS_EXIT_GROUP, if passed { 0 } else { 1 });
    return 179;
}

fn waited(child: i64) -> bool {
    if child < 0 { return false; }
    var status: u32[1] = [0xffffffff];
    return call(knix_abi::SYS_WAIT4, child as u64, address(bytes_of(status))) == child && status[0] == 0;
}

fn delay() -> bool {
    let timeout: u64[2] = [0, 100_000_000];
    return call(knix_abi::SYS_NANOSLEEP, address(bytes_of(timeout))) == 0;
}

fn blocking() -> i32 {
    let opened = call(knix_abi::SYS_EVENTFD, 0);
    if opened < 0 { return 180; }
    let fd = opened as u64;
    let epoll = call(knix_abi::SYS_EPOLL_CREATE1);
    if epoll < 0 || watch(epoll as u64, knix_ready_abi::EPOLL_CTL_ADD, fd, 1) != 0 { return 181; }
    let sender = call(knix_abi::SYS_FORK);
    if sender == 0 { return child_exit(delay() && write_value(fd, 7) == 8); }
    if sender < 0 || next_event(epoll as u64, 1000) != 1 || !read_value(fd, 7) || !waited(sender) { return 182; }
    let wake = call(knix_abi::SYS_FORK);
    if wake == 0 { return child_exit(delay() && write_value(fd, 11) == 8); }
    var output: u64[1] = [0];
    let output_at = address(bytes_of(output));
    let scatter: u64[4] = [output_at, 3, output_at + 3, 5];
    if wake < 0 || call(knix_abi::SYS_READV, fd, address(bytes_of(scatter)), 2) != 8 ||
       output[0] != 11 || !waited(wake) { return 183; }
    let mapped = call(knix_abi::SYS_MMAP, 0, 4096, 3, 0x21, RESERVED, 0);
    let other = call(knix_abi::SYS_EVENTFD2, 2, 0);
    if mapped < 0 || other < 0 || write_value(fd, MAX_COUNT) != 8 { return 184; }
    let shared = mapped as u64;
    let change = other as u64;
    if call(knix_abi::SYS_READ, change, shared, WORD) != 8 || write_value(change, 19) != 8 { return 185; }
    let receiver = call(knix_abi::SYS_FORK);
    if receiver == 0 {
        return child_exit(delay() && call(knix_abi::SYS_READ, change, shared, WORD) == 8 && read_value(fd, MAX_COUNT));
    }
    if receiver < 0 || call(knix_abi::SYS_WRITE, fd, shared, WORD) != 8 || !waited(receiver) || !read_value(fd, 2) {
        return 186;
    }
    return 0;
}

export fn knix_fixture_main() -> i32 {
    let flags = descriptors();
    if flags != 0 { return flags; }
    let io = vector_io();
    if io != 0 { return io; }
    let polling = readiness();
    if polling != 0 { return polling; }
    return blocking();
}
