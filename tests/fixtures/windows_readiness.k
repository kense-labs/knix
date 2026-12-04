import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.elf64;
import knix_core.shim.linux_clock;
import knix_core.shim.linux_stat;
import knix_core.shim.linux_x86_64.readiness;
import knix_core.shim.linux_x86_64.syscall;
import knix_core.shim.linux_x86_64.terminal;

let SIGUSR1: u64 = 10;
let USR1_MASK: u64 = 1 << 9;

struct PollFd {
    descriptor: i32,
    events: u16 = 0,
    returned: u16 = 0xffff,
}

extern fn knix_fixture_readiness_handler() -> u64;
extern fn knix_fixture_readiness_restorer() -> u64;
extern fn knix_fixture_readiness_signal(output: u64[2]&);
extern fn knix_fixture_sleep_thread(stack: u64, clear: u64, delay: u64, result: u64) -> i64;

fn address(bytes: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(bytes); }

fn call(number: u64, first: u64 = 0, second: u64 = 0, third: u64 = 0, fourth: u64 = 0,
        fifth: u64 = 0, sixth: u64 = 0) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(number as u32, first, second, third, fourth, fifth, sixth);
}

fn close(fd: i32) -> bool { return call(knix_abi::SYS_CLOSE, fd as u64) == 0; }

fn write(fd: i32, data: const u8[:]) -> bool {
    return call(knix_abi::SYS_WRITE, fd as u64, address(data), data.len as u64) == data.len;
}

fn wait_for(pid: i64, expected: u32) -> bool {
    var status: u32[1] = [0xffffffff];
    return pid > 0 && call(knix_abi::SYS_WAIT4, pid as u64, address(bytes_of(status))) == pid && status[0] == expected << 8;
}

fn check_poll() -> i32 {
    var descriptors: i32[2] = [-1, -1];
    if call(knix_abi::SYS_PIPE, address(bytes_of(descriptors))) != 0 { return 51; }
    let reader = descriptors[0];
    let writer = descriptors[1];
    var entries: PollFd[4] = [
        PollFd { reader, knix_ready_abi::POLLIN as u16 },
        PollFd { writer, knix_ready_abi::POLLOUT as u16 },
        PollFd { 999 },
        PollFd { -10 },
    ];
    if call(knix_abi::SYS_POLL, address(bytes_of(entries)), 4, 0) != 2 ||
       entries[0].returned != 0 || entries[1].returned != (knix_ready_abi::POLLOUT as u16) ||
       entries[2].returned != (knix_ready_abi::POLLNVAL as u16) || entries[3].returned != 0 ||
       call(knix_abi::SYS_POLL, 7, 1, 0) != knix_abi::ERR_FAULT ||
       call(knix_abi::SYS_POLL, 0, 65, 0) != knix_abi::ERR_INVAL { return 52; }

    let child = call(knix_abi::SYS_FORK);
    if child == 0 {
        let ok = close(reader) && call(knix_abi::SYS_POLL, 0, 0, 25) == 0 && write(writer, "r") && close(writer);
        call(knix_abi::SYS_EXIT_GROUP, if ok { 9 } else { 53 });
    }
    if child < 0 || !close(writer) { return 54; }
    var input: PollFd[1] = [PollFd { reader, knix_ready_abi::POLLIN as u16 }];
    if call(knix_abi::SYS_POLL, address(bytes_of(input)), 1, 1000) != 1 ||
       (input[0].returned & knix_ready_abi::POLLIN) == 0 || !wait_for(child, 9) { return 55; }
    if call(knix_abi::SYS_POLL, address(bytes_of(input)), 1, 0) != 1 ||
       input[0].returned != ((knix_ready_abi::POLLIN | knix_ready_abi::POLLHUP) as u16) { return 56; }
    var byte: u8[1] = [0];
    if call(knix_abi::SYS_READ, reader as u64, address(byte[..]), 1) != 1 || byte[0] != 114 ||
       call(knix_abi::SYS_POLL, address(bytes_of(input)), 1, 0) != 1 ||
       input[0].returned != (knix_ready_abi::POLLHUP as u16) || !close(reader) { return 57; }
    var before: u64[2] = [0, 0];
    var after: u64[2] = [0, 0];
    var timeout: u64[2] = [0, 25000000];
    if call(knix_abi::SYS_CLOCK_GETTIME, 1, address(bytes_of(before))) != 0 ||
       call(knix_abi::SYS_PPOLL, 0, 0, address(bytes_of(timeout))) != 0 ||
       timeout[0] != 0 || timeout[1] != 0 ||
       call(knix_abi::SYS_CLOCK_GETTIME, 1, address(bytes_of(after))) != 0 ||
       (before[0] == after[0] && after[1] < before[1] + 15000000) { return 58; }
    return 0;
}

fn check_terminal() -> i32 {
    let master = call(knix_abi::SYS_OPEN, address("/dev/ptmx\0"), 2 | knix_tty_abi::O_NOCTTY);
    if master < 0 { return 61; }
    let lock: u32[1] = [0];
    if call(knix_abi::SYS_IOCTL, master as u64, knix_tty_abi::TIOCSPTLCK, address(bytes_of(lock))) != 0 { return 61; }
    let peer = call(knix_abi::SYS_IOCTL, master as u64, knix_tty_abi::TIOCGPTPEER, 2 | knix_tty_abi::O_NOCTTY);
    if peer < 0 { return 61; }
    let fd = peer as u64;
    let nfds = fd + 1;
    let bit = (1 as u64) << fd;
    var reads: u64[1] = [bit];
    var writes: u64[1] = [bit];
    var excepts: u64[1] = [bit];
    var timeout: u64[2] = [0, 0];
    let duration = address(bytes_of(timeout));
    let read_bits = address(bytes_of(reads));
    let write_bits = address(bytes_of(writes));
    let except_bits = address(bytes_of(excepts));
    if !write(master as i32, "abc") ||
       call(knix_abi::SYS_SELECT, nfds, read_bits, write_bits, except_bits, duration) != 1 ||
       reads[0] != 0 || writes[0] != bit || excepts[0] != 0 { return 62; }
    reads[0] = bit;
    excepts[0] = bit;
    if !write(master as i32, "\r") ||
       call(knix_abi::SYS_SELECT, nfds, read_bits, write_bits, except_bits, duration) != 2 ||
       reads[0] != bit || writes[0] != bit || excepts[0] != 0 { return 63; }
    var data: u8[4] = [0; 4];
    if call(knix_abi::SYS_READ, fd, address(data[..]), 4) != 4 || data[..] != "abc\n" { return 64; }
    var entries: PollFd[1] = [PollFd { peer as i32, knix_ready_abi::POLLIN as u16 }];
    if !close(master as i32) || call(knix_abi::SYS_POLL, address(bytes_of(entries)), 1, 0) != 1 ||
       (entries[0].returned & knix_ready_abi::POLLHUP) == 0 || !close(peer as i32) { return 65; }
    reads[0] = bit;
    if call(knix_abi::SYS_SELECT, nfds, read_bits, 0, 0, duration) != knix_abi::ERR_BADF || reads[0] != bit { return 66; }
    return 0;
}

fn mask_is(expected: u64) -> bool {
    var mask: u64[1] = [0xffffffffffffffff];
    return call(knix_abi::SYS_RT_SIGPROCMASK, 0, 0, address(bytes_of(mask)), 8) == 0 && mask[0] == expected;
}

fn noticed(count: u64, expected_mask: u64) -> bool {
    var signal: u64[2] = [0, 0];
    knix_fixture_readiness_signal(signal);
    return signal[0] == count && signal[1] == expected_mask;
}

fn clock_ns(id: u64) -> i64 {
    var value: u64[2] = [0, 0];
    if call(knix_abi::SYS_CLOCK_GETTIME, id, address(bytes_of(value))) != 0 { return -1; }
    return (value[0] as i64) * knix_linux_clock::NANOS_PER_SECOND + (value[1] as i64);
}

fn timespec(ns: i64) -> u64[2] {
    let scale = knix_linux_clock::NANOS_PER_SECOND;
    return [(ns / scale) as u64, (ns % scale) as u64];
}

fn nanosleep(ns: i64) -> i64 {
    let delay = timespec(ns);
    return call(knix_abi::SYS_NANOSLEEP, address(bytes_of(delay)));
}

fn absolute_sleep(clock: u64) -> bool {
    let start = clock_ns(clock);
    if start < 0 { return false; }
    let deadline = start + 20_000_000;
    let end = timespec(deadline);
    return call(knix_abi::SYS_CLOCK_NANOSLEEP, clock, 3, address(bytes_of(end)), 1) == 0 &&
           clock_ns(clock) >= deadline;
}

fn check_sleep() -> i32 {
    let zero: u64[2] = [0, 0];
    let invalid_fraction: u64[2] = [0, 1_000_000_000];
    let invalid_seconds: u64[2] = [0xffffffffffffffff, 0];
    if call(knix_abi::SYS_NANOSLEEP, address(bytes_of(zero)), 1) != 0 ||
       call(knix_abi::SYS_CLOCK_NANOSLEEP, knix_linux_clock::REALTIME, 2, address(bytes_of(zero)), 1) != 0 ||
       call(knix_abi::SYS_NANOSLEEP, 0) != knix_abi::ERR_FAULT ||
       call(knix_abi::SYS_NANOSLEEP, address(bytes_of(invalid_seconds))) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_NANOSLEEP, address(bytes_of(invalid_fraction))) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_CLOCK_NANOSLEEP, 4, 0, address(bytes_of(zero))) != knix_abi::ERR_OPNOTSUPP ||
       call(knix_abi::SYS_CLOCK_NANOSLEEP, 55, 0, 0) != knix_abi::ERR_INVAL { return 101; }
    let begin = clock_ns(knix_linux_clock::MONOTONIC);
    if begin < 0 || nanosleep(35_000_000) != 0 || clock_ns(knix_linux_clock::MONOTONIC) < begin + 35_000_000 ||
       !absolute_sleep(knix_linux_clock::MONOTONIC) || !absolute_sleep(knix_linux_clock::REALTIME) ||
       !absolute_sleep(knix_linux_clock::BOOTTIME) { return 102; }

    let word: u32[1] = [0];
    let now = clock_ns(knix_linux_clock::MONOTONIC);
    let timeout = timespec(now + 20_000_000);
    // An absolute futex deadline must use the same epoch as the guest monotonic clock.
    if now < 0 || call(knix_abi::SYS_FUTEX, address(bytes_of(word)), 137, 0,
                       address(bytes_of(timeout)), 0, 0xffffffff) != knix_abi::ERR_TIMEDOUT ||
       clock_ns(knix_linux_clock::MONOTONIC) < now + 20_000_000 { return 103; }
    return 0;
}

fn check_interrupted_sleep(absolute: bool, bad_remainder: bool = false) -> i32 {
    let action: u64[4] = [knix_fixture_readiness_handler(), 0x14000004, knix_fixture_readiness_restorer(), 0];
    let parent = call(knix_abi::SYS_GETPID) as u64;
    if call(knix_abi::SYS_RT_SIGACTION, SIGUSR1, address(bytes_of(action)), 0, 8) != 0 { return 104; }
    let child = call(knix_abi::SYS_FORK);
    if child < 0 { return 105; }
    if child == 0 { return if nanosleep(90_000_000) == 0 && call(knix_abi::SYS_KILL, parent, SIGUSR1) == 0 { 9 } else { 106 }; }

    var remainder: u64[2] = [17, 99];
    let output = if bad_remainder { 1 } else { address(bytes_of(remainder)) };
    var result: i64 = 0;
    if absolute {
        let current = clock_ns(knix_linux_clock::REALTIME);
        if current < 0 { return 107; }
        let deadline = timespec(current + 750_000_000);
        result = call(knix_abi::SYS_CLOCK_NANOSLEEP, knix_linux_clock::REALTIME, 1, address(bytes_of(deadline)), output);
    } else {
        let delay = timespec(750_000_000);
        result = call(knix_abi::SYS_NANOSLEEP, address(bytes_of(delay)), output);
    }
    let expected = if bad_remainder { knix_abi::ERR_FAULT } else { knix_abi::ERR_INTR };
    if result != expected || !noticed(1, 0) || !mask_is(0) || !wait_for(child, 9) { return 108; }
    if absolute && (remainder[0] != 17 || remainder[1] != 99) { return 109; }
    if !absolute && !bad_remainder && (remainder[0] != 0 || remainder[1] == 0 || remainder[1] >= 750_000_000) {
        return 110;
    }
    return 0;
}

fn check_stopped_sleep() -> i32 {
    let child = call(knix_abi::SYS_FORK);
    if child == 0 { return if nanosleep(450_000_000) == 0 { 11 } else { 111 }; }
    var status: u32[1] = [0];
    if child < 0 || nanosleep(45_000_000) != 0 || call(knix_abi::SYS_KILL, child as u64, 19) != 0 ||
       call(knix_abi::SYS_WAIT4, child as u64, address(bytes_of(status)), 2) != child || status[0] != 0x137f {
        return 112;
    }
    if nanosleep(450_000_000) != 0 || call(knix_abi::SYS_KILL, child as u64, 18) != 0 || !wait_for(child, 11) {
        return 113;
    }
    return 0;
}

fn check_thread_sleeps() -> i32 {
    let stack = call(knix_abi::SYS_MMAP, 0, 4096, 3, 0x22, 0xffffffffffffffff);
    if stack < 0 { return 114; }
    var clear: u32[1] = [1];
    var result: i64[1] = [-1];
    let child_delay = timespec(35_000_000);
    if knix_fixture_sleep_thread((stack as u64) + 4096, address(bytes_of(clear)),
                                address(bytes_of(child_delay)), address(bytes_of(result))) <= 0 { return 115; }
    let begin = clock_ns(knix_linux_clock::MONOTONIC);
    if begin < 0 || nanosleep(250_000_000) != 0 || clock_ns(knix_linux_clock::MONOTONIC) < begin + 250_000_000 ||
       clear[0] != 0 || result[0] != 0 { return 116; }
    return 0;
}

fn check_masks() -> i32 {
    let action: u64[4] = [knix_fixture_readiness_handler(), 0x14000004, knix_fixture_readiness_restorer(), 0];
    let blocked: u64[1] = [USR1_MASK];
    let empty: u64[1] = [0];
    let pset: u64[2] = [address(bytes_of(empty)), 8];
    var time: u64[2] = [1, 0];
    let timeout = address(bytes_of(time));
    let pid = call(knix_abi::SYS_GETPID) as u64;
    if call(knix_abi::SYS_RT_SIGACTION, SIGUSR1, address(bytes_of(action)), 0, 8) != 0 ||
       call(knix_abi::SYS_RT_SIGPROCMASK, 2, address(bytes_of(blocked)), 0, 8) != 0 ||
       call(knix_abi::SYS_KILL, pid, SIGUSR1) != 0 ||
       call(knix_abi::SYS_PPOLL, 0, 0, timeout, address(bytes_of(empty)), 128) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_POLL, 0, 0, 10) != 0 || !noticed(0, 0) { return 71; }
    if call(knix_abi::SYS_PPOLL, 0, 0, timeout, address(bytes_of(empty)), 8) != knix_abi::ERR_INTR ||
       !noticed(1, USR1_MASK) || !mask_is(USR1_MASK) { return 72; }
    let child = call(knix_abi::SYS_FORK);
    if child == 0 {
        let ok = call(knix_abi::SYS_POLL, 0, 0, 20) == 0 && call(knix_abi::SYS_KILL, pid, SIGUSR1) == 0;
        call(knix_abi::SYS_EXIT_GROUP, if ok { 7 } else { 73 });
    }
    time[0] = 1;
    time[1] = 0;
    if child < 0 || call(knix_abi::SYS_PSELECT6, 0, 0, 0, 0, timeout, address(bytes_of(pset))) != knix_abi::ERR_INTR ||
       time[0] != 0 || time[1] == 0 || !noticed(2, USR1_MASK) || !mask_is(USR1_MASK) || !wait_for(child, 7) { return 74; }
    return 0;
}

fn add_event(epfd: i64, operation: u64, fd: i32, flags: u32, data: u64) -> i64 {
    var event: u8[knix_ready_abi::EPOLL_EVENT_BYTES] = [0; knix_ready_abi::EPOLL_EVENT_BYTES];
    knix_stat::put_field(event[..], 0, flags, 4);
    knix_stat::put_field(event[..], 4, data, 8);
    return call(knix_abi::SYS_EPOLL_CTL, epfd as u64, operation, fd as u64, address(event[..]));
}

fn event_matches(event: const u8[:], bits: u32, data: u64) -> bool {
    return knix_elf::le32(event, 0) == bits && knix_elf::le64(event, 4) == data;
}

fn check_epoll() -> i32 {
    let epfd = call(knix_abi::SYS_EPOLL_CREATE1, 0x80000);
    let outer = call(knix_abi::SYS_EPOLL_CREATE, 1);
    if epfd < 0 || outer < 0 || call(knix_abi::SYS_EPOLL_CREATE, 0) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_EPOLL_CREATE1, 2) != knix_abi::ERR_INVAL || call(knix_abi::SYS_FCNTL, epfd as u64, 1) != 1 { return 81; }

    var descriptors: i32[2] = [-1, -1];
    if call(knix_abi::SYS_PIPE, address(bytes_of(descriptors))) != 0 { return 82; }
    let reader = descriptors[0];
    let writer = descriptors[1];
    let data: u64 = 0xfedcba9876543210;
    let nested_data: u64 = 0x200000003;
    let read = knix_ready_abi::POLLIN;
    let edge = read | knix_ready_abi::EPOLL_EDGE;
    let oneshot = read | knix_ready_abi::EPOLL_ONESHOT;
    let add = knix_ready_abi::EPOLL_CTL_ADD;
    let modify = knix_ready_abi::EPOLL_CTL_MOD;
    let del = knix_ready_abi::EPOLL_CTL_DEL;
    if add_event(epfd, add, reader, edge, data) != 0 ||
       add_event(epfd, add, reader, edge, data) != knix_abi::ERR_EXIST ||
       add_event(outer, add, epfd as i32, read, nested_data) != 0 ||
       add_event(epfd, add, outer as i32, read, 0) != knix_abi::ERR_LOOP { return 83; }

    let child = call(knix_abi::SYS_FORK);
    if child == 0 {
        let ok = call(knix_abi::SYS_POLL, 0, 0, 20) == 0 && write(writer, "a");
        call(knix_abi::SYS_EXIT_GROUP, if ok { 11 } else { 84 });
    }
    var events: u8[knix_ready_abi::EPOLL_EVENT_BYTES] = [0; knix_ready_abi::EPOLL_EVENT_BYTES];
    let buffer = address(events[..]);
    if child < 0 || call(knix_abi::SYS_EPOLL_WAIT, outer as u64, buffer, 1, 1000) != 1 ||
       !event_matches(events[..], read, nested_data) || !wait_for(child, 11) ||
       call(knix_abi::SYS_EPOLL_WAIT, epfd as u64, 1, 1, 0) != knix_abi::ERR_FAULT ||
       call(knix_abi::SYS_EPOLL_WAIT, epfd as u64, buffer, 1, 0) != 1 || !event_matches(events[..], read, data) ||
       call(knix_abi::SYS_EPOLL_WAIT, outer as u64, buffer, 1, 0) != 0 ||
       call(knix_abi::SYS_EPOLL_WAIT, epfd as u64, buffer, 1, 0) != 0 { return 85; }
    if !write(writer, "b") || call(knix_abi::SYS_EPOLL_WAIT, epfd as u64, buffer, 1, 0) != 1 ||
       !event_matches(events[..], read, data) || add_event(epfd, modify, reader, oneshot, 91) != 0 ||
       call(knix_abi::SYS_EPOLL_WAIT, epfd as u64, buffer, 1, 0) != 1 || !event_matches(events[..], read, 91) ||
       !write(writer, "c") || call(knix_abi::SYS_EPOLL_WAIT, epfd as u64, buffer, 1, 0) != 0 ||
       add_event(epfd, modify, reader, edge, data) != 0 ||
       call(knix_abi::SYS_EPOLL_WAIT, epfd as u64, buffer, 1, 0) != 1 || !event_matches(events[..], read, data) { return 86; }

    let alias = call(knix_abi::SYS_DUP, reader as u64);
    if alias < 0 || !close(reader) || call(knix_abi::SYS_DUP2, writer as u64, reader as u64) != reader ||
       add_event(epfd, del, reader, 0, 0) != knix_abi::ERR_NOENT ||
       !write(writer, "d") || call(knix_abi::SYS_EPOLL_WAIT, epfd as u64, buffer, 1, 0) != 1 ||
       !event_matches(events[..], read, data) || !close(alias as i32) || !close(reader) || !close(writer) { return 87; }
    if call(knix_abi::SYS_PIPE, address(bytes_of(descriptors))) != 0 || !write(descriptors[1], "z") ||
       call(knix_abi::SYS_EPOLL_WAIT, epfd as u64, buffer, 1, 0) != 0 ||
       !close(descriptors[0]) || !close(descriptors[1]) { return 88; }

    let timeout: u64[2] = [0, 15000000];
    if call(knix_abi::SYS_EPOLL_PWAIT2, epfd as u64, buffer, 1, address(bytes_of(timeout))) != 0 || timeout[1] != 15000000 {
        return 89;
    }
    let empty: u64[1] = [0];
    let pid = call(knix_abi::SYS_GETPID) as u64;
    if call(knix_abi::SYS_KILL, pid, SIGUSR1) != 0 ||
       call(knix_abi::SYS_EPOLL_PWAIT, epfd as u64, buffer, 1, 1000, address(bytes_of(empty)), 8) != knix_abi::ERR_INTR ||
       !noticed(3, USR1_MASK) || !mask_is(USR1_MASK) || !close(outer as i32) || !close(epfd as i32) { return 90; }
    return 0;
}

export fn knix_fixture_main(argc: i32) -> i32 {
    if argc == 2 { return check_sleep(); }
    if argc == 3 { return check_interrupted_sleep(false); }
    if argc == 4 { return check_interrupted_sleep(true); }
    if argc == 5 { return check_interrupted_sleep(false, true); }
    if argc == 6 { return check_stopped_sleep(); }
    if argc == 7 { return check_thread_sleeps(); }
    let polled = check_poll();
    if polled != 0 { return polled; }
    let terminal = check_terminal();
    if terminal != 0 { return terminal; }
    let signals = check_masks();
    if signals != 0 { return signals; }
    let epoll = check_epoll();
    if epoll != 0 { return epoll; }
    return if write(1, "guest descriptor readiness, epoll and signal masks passed\n") { 42 } else { 75 };
}
