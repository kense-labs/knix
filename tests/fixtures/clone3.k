import knix_core from "../../src";
import knix_core.platform.linux_file;
import knix_core.platform.linux_kernel;

let SHARED_THREAD: u64 = 0x50f00;
let SET_TLS: u64 = 0x80000;
let PARENT_SET_TID: u64 = 0x100000;
let CHILD_CLEAR_TID: u64 = 0x200000;
let CHILD_SET_TID: u64 = 0x1000000;
let DETACHED: u64 = 0x400000;
let STACK_BYTES: u64 = 65536;
let GUARD_BYTES: u64 = 4096;

struct CloneArguments {
    flags: u64 = SHARED_THREAD | SET_TLS | PARENT_SET_TID | CHILD_SET_TID | CHILD_CLEAR_TID,
    pidfd: u64 = 0,
    child_tid: u64 = 0,
    parent_tid: u64 = 0,
    exit_signal: u64 = 0,
    stack: u64 = 0,
    stack_size: u64 = STACK_BYTES,
    tls: u64 = 0,
    set_tid: u64 = 0,
    set_tid_size: u64 = 0,
    cgroup: u64 = 0,
    extension: u64 = 0,
}

struct Observations {
    parent_tid: i32 = 0,
    child_tid: i32 = 0,
    tid: i32 = 0,
    pad 4,
    stack: u64 = 0,
    tls: u64 = 0,
}

extern fn knix_fixture_clone(args: u64, size: u64, observations: Observations&) -> i64;
extern fn knix_fixture_load(word: const i32&) -> i32;
extern fn knix_fixture_store(word: i32&, value: i32);

export fn knix_fixture_main() -> i32 {
    let mmap = knix_linux_kernel::number(9, 222);
    let mapped = knix_linux_kernel::invoke(mmap, 0, STACK_BYTES, 0, 0x22, 0xffffffffffffffff);
    if mapped < 0 { return 9; }
    let stack = mapped as u64;
    let mprotect = knix_linux_kernel::number(10, 226);
    if knix_linux_kernel::invoke(mprotect, stack + GUARD_BYTES, STACK_BYTES - GUARD_BYTES, 3) != 0 { return 9; }

    let tls: u64[1] = [0x123456789abcdef0];
    var state: Observations[1] = [Observations {}];
    let parent_tid = knix_linux_kernel::buffer_address(bytes_of(state));
    let child_tid = parent_tid + 4;
    var args: CloneArguments[1] = [CloneArguments { child_tid: child_tid, parent_tid: parent_tid,
                                                   stack: stack, tls: knix_linux_kernel::buffer_address(bytes_of(tls)) }];
    let address = knix_linux_kernel::buffer_address(bytes_of(args));
    let short = knix_fixture_clone(address, 63, state[0]);
    if short == -38 { return 77; }
    if short != -22 || knix_fixture_clone(address, 4097, state[0]) != -7 ||
       knix_fixture_clone(0, 64, state[0]) != -14 { return 10; }
    args[0].extension = 1;
    if knix_fixture_clone(address, 96, state[0]) != -7 { return 11; }
    args[0].extension = 0;
    args[0].exit_signal = 17;
    if knix_fixture_clone(address, 64, state[0]) != -22 { return 12; }
    args[0].exit_signal = 0;
    args[0].flags |= DETACHED;
    if knix_fixture_clone(address, 64, state[0]) != -22 { return 13; }
    args[0].flags &= ~DETACHED;
    args[0].stack_size = 0xffffffffffffffff;
    if knix_fixture_clone(address, 64, state[0]) != -22 { return 14; }
    args[0].stack_size = STACK_BYTES;
    if state[0].parent_tid != 0 || knix_fixture_load(state[0].child_tid) != 0 { return 15; }

    let sizes: u64[4] = [64, 80, 88, 96];
    let futex = knix_linux_kernel::number(202, 98);
    let gettid = knix_linux_kernel::number(186, 178);
    for i in sizes.len {
        state[0].parent_tid = -1;
        knix_fixture_store(state[0].child_tid, -1);
        knix_fixture_store(state[0].tid, 0);
        let id = knix_fixture_clone(address, sizes[i], state[0]);
        if id <= 0 || id != state[0].parent_tid || id == knix_linux_kernel::invoke(gettid, 0) { return 20 + (i as i32); }
        var current = knix_fixture_load(state[0].child_tid);
        while current != 0 {
            let result = knix_linux_kernel::invoke(futex, child_tid, 0, current as! u64);
            if result < 0 && result != -11 && result != -4 { return 30 + (i as i32); }
            current = knix_fixture_load(state[0].child_tid);
        }
        if knix_fixture_load(state[0].tid) != id || state[0].stack != stack + STACK_BYTES || state[0].tls != tls[0] {
            return 40 + (i as i32);
        }
    }
    if knix_linux_kernel::invoke(knix_linux_kernel::number(11, 215), stack, STACK_BYTES) != 0 { return 49; }
    let message = "guest clone3 threads and ABI passed\n";
    return if knix_linux_file::write(1, message) == message.len { 42 } else { 50 };
}
