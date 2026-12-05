import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_x86_64.syscall;

let PAGE: u64 = 4096;
let WAIT: u64 = 0;
let WAKE: u64 = 1;
let REQUEUE: u64 = 3;
let WAKE_OP: u64 = 5;
let PRIVATE: u64 = 128;

struct Comparison {
    operation: u64 = 0,
    operand: u64 = 0,
    wakes_second: bool = false,
}

extern fn knix_fixture_copy_memory(destination: u64, source: u64, length: u64);

fn address(data: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(data); }
fn call(op: u64, a: u64 = 0, b: u64 = 0, c: u64 = 0, d: u64 = 0, e: u64 = 0, f: u64 = 0) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(op as u32, a, b, c, d, e, f);
}

fn encode(op: u64, operand: u64, compare: u64, expected: u64) -> u64 {
    return (op << 28) | (compare << 24) | ((operand & 0xfff) << 12) | (expected & 0xfff);
}

fn update(a: u64, b: u64, operation: u64) -> i64 { return call(knix_abi::SYS_FUTEX, a, WAKE_OP | PRIVATE, 0, 0, b, operation); }

fn word(at: u64) -> u32 {
    var value: u32[1] = [0];
    knix_fixture_copy_memory(address(bytes_of(value)), at, 4);
    return value[0];
}

fn operations() -> i32 {
    var words: u32[3] = [0xcafe1234, 4, 0x89abcdef];
    let a = address(bytes_of(words));
    let b = a + 4;
    let initial = update(a, b, encode(0, 0xff9, 0, 4));
    if initial != 0 || words[1] != 0xfffffff9 { return 181; }
    if update(a, b, encode(1, 5, 2, 0)) != 0 || words[1] != 0xfffffffe ||
       update(a, b, encode(0, 3, 3, 0xffe)) != 0 || words[1] != 3 ||
       update(a, b, encode(10, 8, 4, 0)) != 0 || words[1] != 0x103 ||
       update(a, b, encode(3, 0xffe, 5, 0)) != 0 || words[1] != 1 ||
       update(a, b, encode(4, 4, 1, 0)) != 0 || words[1] != 5 { return 182; }
    if update(a, b, encode(8, 0xfff, 0, 5)) != 0 || words[1] != 0x80000000 ||
       update(a, b, encode(7, 3, 0, 0)) != knix_abi::ERR_NOSYS || words[1] != 0x80000000 ||
       update(a, b, encode(0, 19, 7, 0)) != knix_abi::ERR_NOSYS || words[1] != 19 ||
       update(a, 0, encode(0, 1, 0, 0)) != knix_abi::ERR_FAULT ||
       update(a, 0, encode(7, 0, 0, 0)) != knix_abi::ERR_NOSYS ||
       update(a, b + 1, encode(0, 1, 0, 0)) != knix_abi::ERR_INVAL ||
       words[0] != 0xcafe1234 || words[2] != 0x89abcdef { return 183; }
    return 0;
}

fn wait_on(word: u64) -> i64 {
    let pid = call(knix_abi::SYS_FORK);
    if pid == 0 {
        let timeout: u64[2] = [2, 0];
        let result = call(knix_abi::SYS_FUTEX, word, WAIT, 0, address(bytes_of(timeout)));
        call(knix_abi::SYS_EXIT_GROUP, if result == 0 { 42 } else { 1 });
    }
    return pid;
}

fn queued(word: u64, expected: i64 = 1) -> bool {
    for _ in 500 {
        let count = call(knix_abi::SYS_FUTEX, word, REQUEUE, 0, (expected as u64) + 1, word);
        if count == expected { return true; }
        if count < 0 || count > expected || call(knix_abi::SYS_POLL, 0, 0, 1) != 0 { return false; }
    }
    return false;
}

fn collected(pid: i64) -> bool {
    var status: u32[1] = [0];
    return call(knix_abi::SYS_WAIT4, pid as u64, address(bytes_of(status))) == pid && status[0] == 42 * 256;
}

fn wake_two(a: u64, b: u64, target: u64, comparison: Comparison) -> i32 {
    let first = wait_on(a);
    let second = wait_on(b);
    if first <= 0 || second <= 0 || !queued(a) || !queued(b) { return 185; }
    if call(knix_abi::SYS_FUTEX, a, WAKE_OP, 1, 1, target, encode(0, 0xfff, 7, 0)) != knix_abi::ERR_NOSYS ||
       word(b) != 0xffffffff || !queued(a) || !queued(b) { return 186; }
    let operation = encode(1, 13, comparison.operation, comparison.operand);
    let count = call(knix_abi::SYS_FUTEX, a, WAKE_OP, 0, 0xffffffff, target, operation);
    let expected = if comparison.wakes_second { 2 } else { 1 };
    if count != expected || word(b) != 12 || call(knix_abi::SYS_FUTEX, a, WAKE, 1) != 0 ||
       call(knix_abi::SYS_FUTEX, b, WAKE, 1) != 2 - expected || !collected(first) || !collected(second) { return 187; }
    return 0;
}

fn same_word() -> i32 {
    let mapped = call(knix_abi::SYS_MMAP, 0, PAGE, 3, 0x21, 0xffffffffffffffff);
    if mapped < 0 { return 188; }
    let key = mapped as u64;
    let first = wait_on(key);
    let second = wait_on(key);
    if first <= 0 || second <= 0 || !queued(key, 2) ||
       call(knix_abi::SYS_FUTEX, key, WAKE_OP, 1, 1, key, encode(4, 1, 0, 0)) != 2 ||
       word(key) != 1 || !collected(first) || !collected(second) ||
       call(knix_abi::SYS_FUTEX, key, WAKE, 1) != 0 { return 189; }
    return if call(knix_abi::SYS_MUNMAP, key, PAGE) == 0 { 0 } else { 190 };
}

fn write_only() -> bool {
    let mapped = call(knix_abi::SYS_MMAP, 0, PAGE, 2, 0x22, 0xffffffffffffffff);
    if mapped < 0 { return false; }
    let source = mapped as u64;
    return call(knix_abi::SYS_FUTEX, source, WAKE_OP, 1, 1, source + 4, encode(0, 7, 0, 0)) == 0 &&
           update(source, source + 4, encode(1, 5, 0, 7)) == 0 &&
           call(knix_abi::SYS_MPROTECT, source, PAGE, 1) == 0 && word(source) == 0 && word(source + 4) == 12 &&
           call(knix_abi::SYS_MUNMAP, source, PAGE) == 0;
}

fn shared_alias(path: u64) -> i32 {
    let file = call(knix_abi::SYS_OPENAT, 0xffffff9c, path, 0x242, 0x180);
    if file < 0 || call(knix_abi::SYS_FTRUNCATE, file as u64, PAGE) != 0 { return 191; }
    let mapped = call(knix_abi::SYS_MMAP, 0, PAGE, 3, 1, file as u64);
    let alias = call(knix_abi::SYS_MMAP, 0, PAGE, 3, 1, file as u64);
    if mapped < 0 || alias < 0 || mapped == alias || call(knix_abi::SYS_CLOSE, file as u64) != 0 { return 192; }
    let source = mapped as u64;
    let other = alias as u64;
    if call(knix_abi::SYS_MPROTECT, source, PAGE, 1) != 0 || call(knix_abi::SYS_MPROTECT, other, PAGE, 1) != 0 ||
       call(knix_abi::SYS_FUTEX, source, WAKE_OP, 1, 1, other + 4, encode(0, 1, 0, 0)) != knix_abi::ERR_FAULT ||
       word(source + 4) != 0 || call(knix_abi::SYS_MPROTECT, other, PAGE, 3) != 0 { return 193; }
    let result = wake_two(source, source + 4, other + 4, Comparison { 0, 0xfff, true });
    if result != 0 { return result; }
    return if call(knix_abi::SYS_MUNMAP, source, PAGE) == 0 && call(knix_abi::SYS_MUNMAP, other, PAGE) == 0 { 0 } else { 194 };
}

export fn knix_fixture_main(argc: i32, argv: const u64[2]&) -> i32 {
    if argc == 2 { return shared_alias(argv[1]); }
    let codes = operations();
    if codes != 0 { return codes; }
    if !write_only() { return 196; }
    let comparisons: Comparison[6] = [Comparison { 0, 0xfff, true }, Comparison { 1, 0xfff, false },
                                     Comparison { 2, 0, true }, Comparison { 3, 0xfff, true },
                                     Comparison { 4, 0, false }, Comparison { 5, 0xfff, true }];
    for comparison in comparisons {
        let mapped = call(knix_abi::SYS_MMAP, 0, PAGE, 3, 0x21, 0xffffffffffffffff);
        if mapped < 0 { return 184; }
        let a = mapped as u64;
        let result = wake_two(a, a + 4, a + 4, comparison);
        if result != 0 { return result; }
        if call(knix_abi::SYS_MUNMAP, a, PAGE) != 0 { return 195; }
    }
    return same_word();
}
