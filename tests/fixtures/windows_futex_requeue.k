import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_x86_64.syscall;
import fixtures from ".";
import fixtures.pthread_api;

let PAGE: u64 = 4096;
let WAKE: u64 = 1;
let REQUEUE: u64 = 3;
let CMP_REQUEUE: u64 = 4;
let WAIT_BITSET: u64 = 9;
let WAKE_BITSET: u64 = 10;
let PRIVATE: u64 = 128;
let MATCH_BIT: u64 = 8;

fn address(data: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(data); }

fn call(op: u64, a: u64 = 0, b: u64 = 0, c: u64 = 0, d: u64 = 0, e: u64 = 0, f: u64 = 0) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(op as u32, a, b, c, d, e, f);
}

fn futex(source: u64, op: u64, wake: u64, move: u64 = 0, destination: u64 = 0, compare: u64 = 0) -> i64 {
    return call(knix_abi::SYS_FUTEX, source, op, wake, move, destination, compare);
}

fn wait_until_queued(source: u64, flags: u64, expected: u64) -> bool {
    for _ in 500 {
        let queued = futex(source, CMP_REQUEUE | flags, 0, expected + 1, source, 0);
        if queued == (expected as i64) { return true; }
        if queued < 0 || queued > (expected as i64) || call(knix_abi::SYS_POLL, 0, 0, 1) != 0 { return false; }
    }
    return false;
}

fn absolute_timeout(milliseconds: u64, expires: u64[2]&) -> bool {
    if call(knix_abi::SYS_CLOCK_GETTIME, 1, address(bytes_of(expires))) != 0 { return false; }
    let nanos = expires[1] + milliseconds * 1_000_000;
    expires[0] += nanos / 1_000_000_000;
    expires[1] = nanos % 1_000_000_000;
    return true;
}

fn start_waiter(source: u64, expires: const u64[2]&) -> i64 {
    let child = call(knix_abi::SYS_FORK);
    if child == 0 {
        let result = futex(source, WAIT_BITSET, 0, address(bytes_of(expires)), 0, MATCH_BIT);
        let status: u64 = if result == 0 { 42 } else if result == knix_abi::ERR_TIMEDOUT { 43 } else { 44 };
        call(knix_abi::SYS_EXIT_GROUP, status);
    }
    return child;
}

fn collected(child: i64, expected: u32) -> bool {
    var status: u32[1] = [0];
    return child > 0 && call(knix_abi::SYS_WAIT4, child as u64, address(bytes_of(status))) == child && status[0] == expected << 8;
}

fn check_arguments(source: u64) -> bool {
    let destination = source + 4;
    return futex(source, CMP_REQUEUE, 0, 1, destination, 1) == knix_abi::ERR_AGAIN &&
           futex(source, CMP_REQUEUE, 0, 1, destination + 1, 1) == knix_abi::ERR_INVAL &&
           futex(source, REQUEUE, 0, 1, 0) == knix_abi::ERR_FAULT &&
           futex(source, REQUEUE, 0xffffffff, 1, destination) == knix_abi::ERR_INVAL &&
           futex(source, REQUEUE, 0, 0xffffffff, destination) == knix_abi::ERR_INVAL &&
           futex(source, REQUEUE | 256, 0, 1, destination) == knix_abi::ERR_NOSYS;
}

fn wake_and_move(source: u64, destination: u64, wake_address: u64, op: u64) -> i32 {
    var expires: u64[2] = [0; 2];
    if !absolute_timeout(3000, expires) { return 150; }
    let first = start_waiter(source, expires);
    let second = start_waiter(source, expires);
    if first <= 0 || second <= 0 || !wait_until_queued(source, 0, 2) { return 151; }
    if futex(source, CMP_REQUEUE, 1, 1, destination, 1) != knix_abi::ERR_AGAIN ||
       !wait_until_queued(source, 0, 2) || futex(source, op, 1, 1, destination) != 2 ||
       futex(source, WAKE, 2) != 0 || futex(wake_address, WAKE | PRIVATE, 1) != 0 ||
       futex(wake_address, WAKE_BITSET, 1, 0, 0, 4) != 0 ||
       futex(wake_address, WAKE_BITSET, 1, 0, 0, MATCH_BIT) != 1 { return 152; }
    return if collected(first, 42) && collected(second, 42) { 0 } else { 153 };
}

fn requeued_timeout(source: u64, destination: u64) -> i32 {
    var expires: u64[2] = [0; 2];
    if !absolute_timeout(800, expires) { return 154; }
    let child = start_waiter(source, expires);
    if child <= 0 || !wait_until_queued(source, 0, 1) ||
       futex(source, REQUEUE, 0, 1, destination) != 1 || futex(source, WAKE, 1) != 0 { return 155; }
    return if collected(child, 43) && futex(destination, WAKE, 1) == 0 { 0 } else { 156 };
}

fn private_requeue() -> i32 {
    var word: u32[1] = [0];
    let source = address(bytes_of(word));
    var thread: u64 = 0;
    if !knix_pthread::create(thread, source) || !wait_until_queued(source, PRIVATE, 1) { return 157; }
    if futex(source, CMP_REQUEUE | PRIVATE, 0, 1, 0) != 1 ||
       futex(source, WAKE | PRIVATE, 1) != 0 || futex(0, WAKE | PRIVATE, 1) != 1 { return 158; }
    var result: u64 = 0;
    return if knix_pthread::pthread_join(thread, result) == 0 && result == 42 { 0 } else { 159 };
}

fn readonly_keys(source: u64) -> bool {
    let local = call(knix_abi::SYS_MMAP, 0, PAGE, 3, 0x22, 0xffffffffffffffff);
    let shared = call(knix_abi::SYS_MMAP, 0, PAGE, 3, 0x21, 0xffffffffffffffff);
    if local < 0 || shared < 0 { return false; }
    let a = local as u64;
    let b = shared as u64;
    return call(knix_abi::SYS_MPROTECT, a, PAGE, 1) == 0 && call(knix_abi::SYS_MPROTECT, b, PAGE, 1) == 0 &&
           futex(source, REQUEUE, 0, 1, a) == knix_abi::ERR_FAULT &&
           futex(a, CMP_REQUEUE, 0, 1, source) == knix_abi::ERR_FAULT &&
           futex(a, CMP_REQUEUE | PRIVATE, 0, 1, b) == 0 && futex(b, CMP_REQUEUE, 0, 1, source) == 0 &&
           futex(source, CMP_REQUEUE, 0, 1, b) == 0 &&
           call(knix_abi::SYS_MUNMAP, a, PAGE) == 0 && call(knix_abi::SYS_MUNMAP, b, PAGE) == 0;
}

fn file_alias(source: u64) -> i32 {
    let file = call(knix_abi::SYS_OPENAT, 0xffffff9c, address("/work/requeue.bin\0"), 0x242, 0x180);
    if file < 0 || call(knix_abi::SYS_FTRUNCATE, file as u64, 2 * PAGE) != 0 { return 161; }
    let mapping = call(knix_abi::SYS_MMAP, 0, 2 * PAGE, 3, 1, file as u64, 0);
    let alias = call(knix_abi::SYS_MMAP, 0, PAGE, 3, 1, file as u64, PAGE);
    if mapping < 0 || alias < 0 || mapping + (PAGE as i64) == alias || call(knix_abi::SYS_CLOSE, file as u64) != 0 { return 162; }
    if call(knix_abi::SYS_MPROTECT, (mapping as u64) + PAGE, PAGE, 1) != 0 { return 166; }
    let checked = wake_and_move(source, (mapping as u64) + PAGE, alias as u64, REQUEUE);
    if checked != 0 { return checked; }
    return if call(knix_abi::SYS_MUNMAP, mapping as u64, 2 * PAGE) == 0 &&
              call(knix_abi::SYS_MUNMAP, alias as u64, PAGE) == 0 { 0 } else { 163 };
}

export fn knix_fixture_main(argc: i32) -> i32 {
    let mapping = call(knix_abi::SYS_MMAP, 0, PAGE, 3, 0x21, 0xffffffffffffffff);
    if mapping < 0 || !check_arguments(mapping as u64) || !readonly_keys(mapping as u64) { return 164; }
    let source = mapping as u64;
    let shared = wake_and_move(source, source + 4, source + 4, REQUEUE);
    if shared != 0 { return shared; }
    var word: u32[1] = [0];
    let private = address(bytes_of(word));
    let across_spaces = wake_and_move(source, private, private, CMP_REQUEUE);
    if across_spaces != 0 { return across_spaces; }
    let timed = requeued_timeout(source, source + 4);
    if timed != 0 { return timed; }
    let local = private_requeue();
    if local != 0 { return local; }
    if argc > 1 {
        let aliases = file_alias(source);
        if aliases != 0 { return aliases; }
    }
    return if call(knix_abi::SYS_MUNMAP, source, PAGE) == 0 { 0 } else { 165 };
}
