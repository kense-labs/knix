import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_x86_64.syscall;
import fixtures from ".";
import fixtures.pthread_api;

let PAGE: u64 = 4096;
let FILE = "/work/shared-futex.bin\0";
let WAIT: u64 = 0;
let WAKE: u64 = 1;
let WAIT_BITSET: u64 = 9;
let WAKE_BITSET: u64 = 10;
let WAKE_PRIVATE: u64 = 129;
let OWNER_DIED: u32 = 0x40000000;
let WAITERS: u32 = 0x80000000;

extern fn knix_fixture_copy_memory(target: u64, source: u64, length: u64);

fn address(data: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(data); }

fn call(number: u64, a: u64 = 0, b: u64 = 0, c: u64 = 0, d: u64 = 0, e: u64 = 0, f: u64 = 0) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(number as u32, a, b, c, d, e, f);
}

fn word(at: u64) -> u32 {
    var out: u32[1] = [0];
    knix_fixture_copy_memory(address(bytes_of(out)), at, 4);
    return out[0];
}

fn store(at: u64, value: u32) {
    let src: u32[1] = [value];
    knix_fixture_copy_memory(at, address(bytes_of(src)), 4);
}

fn wait_for_ready(ready: u64) -> bool {
    let timeout: u64[2] = [0, 750000000];
    if word(ready) == 0 {
        let result = call(knix_abi::SYS_FUTEX, ready, WAIT, 0, address(bytes_of(timeout)));
        if result != 0 && result != knix_abi::ERR_AGAIN { return false; }
    }
    return word(ready) == 1;
}

fn wait_for(child: i64, expected: u32) -> bool {
    var status: u32[1] = [0];
    return child > 0 && call(knix_abi::SYS_WAIT4, child as u64, address(bytes_of(status))) == child &&
           status[0] == expected << 8;
}

fn wake_bitset(at: u64) -> bool {
    for _ in 50 {
        let woken = call(knix_abi::SYS_FUTEX, at, WAKE_BITSET, 1, 0, 0, 4);
        if woken == 1 { return true; }
        if woken != 0 || call(knix_abi::SYS_POLL, 0, 0, 2) != 0 { return false; }
    }
    return false;
}

fn rendezvous(ready: u64, primary: u64, alias: u64, replace_ready: bool) -> i32 {
    let child = call(knix_abi::SYS_FORK);
    if child == 0 {
        store(ready, 1);
        call(knix_abi::SYS_FUTEX, ready, WAKE, 1);
        let result = call(knix_abi::SYS_FUTEX, primary, WAIT_BITSET, 0, 0, 0, 4);
        if result == 0 {
            store(ready, 9);
            store(primary, 0x1256);
        }
        call(knix_abi::SYS_EXIT_GROUP, if result == 0 { 7 } else { 81 });
    }
    if child < 0 || !wait_for_ready(ready) { return 51; }
    if replace_ready {
        if call(knix_abi::SYS_MMAP, ready, PAGE, 3, 0x32, 0xffffffffffffffff, 0) != (ready as i64) ||
           word(ready) != 0 { return 52; }
        if call(knix_abi::SYS_MPROTECT, alias, PAGE, 0) != 0 ||
           call(knix_abi::SYS_FUTEX, alias, WAKE, 1) != knix_abi::ERR_FAULT ||
           call(knix_abi::SYS_MPROTECT, alias, PAGE, 3) != 0 { return 53; }
    }
    if call(knix_abi::SYS_FUTEX, alias, WAKE_PRIVATE, 1) != 0 ||
       call(knix_abi::SYS_FUTEX, alias, WAKE_BITSET, 1, 0, 0, 2) != 0 ||
       call(knix_abi::SYS_FUTEX, alias + 4, WAKE, 1) != 0 { return 54; }
    if !wake_bitset(alias) || !wait_for(child, 7) || word(alias) != 0x1256 { return 55; }
    if word(ready) != (if replace_ready { 0 } else { 9 }) { return 56; }
    return 0;
}

fn anonymous_shared() -> i32 {
    let result = call(knix_abi::SYS_MMAP, 0, 2 * PAGE, 3, 0x21, 0xffffffffffffffff, 0);
    if result < 0 { return 57; }
    let pointer = result as u64;
    if word(pointer) != 0 || word(pointer + PAGE) != 0 { return 58; }
    let verified = rendezvous(pointer, pointer + PAGE, pointer + PAGE, true);
    if verified != 0 { return verified; }
    if call(knix_abi::SYS_MSYNC, pointer + PAGE, PAGE, 4) != 0 ||
       call(knix_abi::SYS_MUNMAP, pointer, 2 * PAGE) != 0 { return 59; }
    return 0;
}

fn owner_death(ready: u64, lock: u64, alias: u64) -> i32 {
    store(ready, 0);
    store(lock, 0);
    let child = call(knix_abi::SYS_FORK);
    if child == 0 {
        var item: u64[1] = [0];
        var head: u64[3] = [address(bytes_of(item)), 0, 0];
        let list = address(bytes_of(head));
        item[0] = list;
        head[1] = ((lock as i64) - (address(bytes_of(item)) as i64)) as! u64;
        if call(knix_abi::SYS_SET_ROBUST_LIST, list, 24) != 0 { call(knix_abi::SYS_EXIT_GROUP, 82); }
        store(lock, WAITERS | (call(knix_abi::SYS_GETPID) as u32));
        store(ready, 1);
        call(knix_abi::SYS_FUTEX, ready, WAKE, 1);
        call(knix_abi::SYS_POLL, 0, 0, 120);
        call(knix_abi::SYS_EXIT_GROUP, 8);
    }
    if child < 0 || !wait_for_ready(ready) { return 60; }
    let timeout: u64[2] = [0, 750000000];
    let result = call(knix_abi::SYS_FUTEX, alias, WAIT, WAITERS | (child as u32), address(bytes_of(timeout)));
    if result != 0 || word(alias) != (WAITERS | OWNER_DIED) || !wait_for(child, 8) { return 61; }
    return 0;
}

fn waiter_outlives_mapping() -> i32 {
    let opened = call(knix_abi::SYS_OPENAT, 0xffffff9c, address(FILE), 2);
    if opened < 0 { return 66; }
    let file = opened as u64;
    let first = call(knix_abi::SYS_MMAP, 0, PAGE, 3, 1, file, 0);
    if first < 0 { return 67; }
    let address = first as u64;
    let ready = knix_pthread::knix_fixture_thread_state();
    knix_pthread::knix_fixture_write_word(ready, 0);
    var thread: u64 = 0;
    if !knix_pthread::create(thread, address) { return 68; }
    for _ in 50 {
        if knix_pthread::knix_fixture_read_word(ready) != 0 { break; }
        if call(knix_abi::SYS_SCHED_YIELD) != 0 { return 69; }
    }
    if knix_pthread::knix_fixture_read_word(ready) != 1 ||
       call(knix_abi::SYS_POLL, 0, 0, 10) != 0 ||
       call(knix_abi::SYS_MMAP, address, PAGE, 3, 0x32, 0xffffffffffffffff, 0) != first ||
       call(knix_abi::SYS_FUTEX, address, WAKE, 1) != 0 { return 70; }

    let second = call(knix_abi::SYS_MMAP, 0, PAGE, 3, 1, file, 0);
    if second < 0 || second == first || call(knix_abi::SYS_CLOSE, file) != 0 ||
       call(knix_abi::SYS_FUTEX, second as u64, WAKE, 1) != 1 { return 71; }
    var result: u64 = 0;
    if knix_pthread::pthread_join(thread, result) != 0 || result != 71 { return 72; }
    if call(knix_abi::SYS_MUNMAP, address, PAGE) != 0 ||
       call(knix_abi::SYS_MUNMAP, second as u64, PAGE) != 0 { return 73; }
    return 0;
}

fn workspace_shared() -> i32 {
    let opened = call(knix_abi::SYS_OPENAT, 0xffffff9c, address(FILE), 0x242, 0x1a4);
    if opened < 0 { return 62; }
    let file = opened as u64;
    if call(knix_abi::SYS_FTRUNCATE, file, 3 * PAGE) != 0 { return 63; }
    let first = call(knix_abi::SYS_MMAP, 0, 2 * PAGE, 3, 1, file, PAGE);
    let second = call(knix_abi::SYS_MMAP, 0, PAGE, 3, 1, file, 2 * PAGE);
    if first < 0 || second < 0 || first + (PAGE as i64) == second ||
       call(knix_abi::SYS_CLOSE, file) != 0 { return 64; }
    let ready = first as u64;
    let lock = ready + PAGE;
    let alias = second as u64;
    let verified = rendezvous(ready, lock, alias, false);
    if verified != 0 { return verified; }
    let recovered = owner_death(ready, lock, alias);
    if recovered != 0 { return recovered; }
    if call(knix_abi::SYS_MUNMAP, alias, PAGE) != 0 ||
       call(knix_abi::SYS_MUNMAP, ready, 2 * PAGE) != 0 { return 65; }
    return waiter_outlives_mapping();
}

export fn knix_fixture_main(argc: i32) -> i32 {
    return if argc > 1 { workspace_shared() } else { anonymous_shared() };
}
