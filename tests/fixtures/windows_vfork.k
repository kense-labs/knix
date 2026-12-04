import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_x86_64.syscall;
import fixtures from ".";
import fixtures.pthread_api;

let PAGE_SIZE: u64 = 4096;
let CHILD_SETTID: u64 = 0x01000000;
let CHILD_CLEARTID: u64 = 0x00200000;
let CLONE_VM: u64 = 0x100;
let CLONE_VFORK: u64 = 0x4000;
let CLONE_CLEAR_SIGHAND: u64 = 0x100000000;

extern fn knix_fixture_vfork(marker: u64, pathname: u64, arguments: u64) -> i64;
extern fn knix_fixture_vfork_clone3(args: u64, size: u64, marker: u64, stack_pointer: u64) -> i64;
extern fn knix_fixture_vfork_peer(marker: u64, ready: u64, release: u64) -> i64;
extern fn knix_fixture_locked_bits(word: u32&) -> i32;
extern fn posix_spawn(pid: i32&, path: const u8&, actions: u64, attributes: u64,
                      arguments: const u64[3]&, environment: const u64[1]&) -> i32;

fn call(number: u64, first: u64 = 0, second: u64 = 0, third: u64 = 0, fourth: u64 = 0) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(number as u32, first, second, third, fourth, 0, 0);
}

fn address(bytes: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(bytes); }

fn page() -> i64 {
    return knix_linux_kernel::invoke(knix_abi::SYS_MMAP as u32, 0, PAGE_SIZE, 3, 0x22, 0xffffffffffffffff);
}

fn exited(pid: i64, code: u32) -> bool {
    var status: u32[1] = [0; 1];
    return pid > 0 && call(knix_abi::SYS_WAIT4, pid as u64, address(bytes_of(status))) == pid &&
           status[0] == code * 256;
}

fn check_exit() -> bool {
    let mapping = page();
    if mapping < 0 { return false; }
    let memory = mapping as u64;
    let pid = knix_fixture_vfork(memory, 0, 0);
    if !exited(pid, 7) { return false; }

    var pair: u32[2] = [0; 2];
    var byte: u8[1] = [0; 1];
    if call(knix_abi::SYS_PIPE, address(bytes_of(pair))) != 0 ||
       call(knix_abi::SYS_WRITE, pair[1], memory, 1) != 1 ||
       call(knix_abi::SYS_READ, pair[0], memory, 1) != knix_abi::ERR_FAULT ||
       call(knix_abi::SYS_READ, pair[0], address(byte[..]), 1) != 1 || byte[..] != "v" { return false; }
    return call(knix_abi::SYS_CLOSE, pair[0]) == 0 && call(knix_abi::SYS_CLOSE, pair[1]) == 0 &&
           call(knix_abi::SYS_MUNMAP, memory, PAGE_SIZE) == 0;
}

fn input_pipe() -> i64 {
    var pair: u32[2] = [0; 2];
    if call(knix_abi::SYS_PIPE, address(bytes_of(pair))) != 0 { return -1; }
    if pair[0] != 0 && (call(knix_abi::SYS_DUP2, pair[0], 0) != 0 || call(knix_abi::SYS_CLOSE, pair[0]) != 0) { return -1; }
    return pair[1];
}

fn release_child(pid: i64, writer: i64) -> bool {
    return pid > 0 && call(knix_abi::SYS_WAIT4, pid as u64, 0, 1) == 0 &&
           call(knix_abi::SYS_WRITE, writer as u64, address("r"), 1) == 1 && exited(pid, 11) &&
           call(knix_abi::SYS_CLOSE, writer as u64) == 0 && call(knix_abi::SYS_CLOSE, 0) == 0;
}

fn check_exec() -> bool {
    let writer = input_pipe();
    if writer < 0 { return false; }
    let path = address("/target\0");
    let argv: u64[3] = [path, address("child\0"), 0];
    var marker: u32[2] = [0, 0xffffffff];
    let pid = knix_fixture_vfork(address(bytes_of(marker)), path, address(bytes_of(argv)));
    return marker[0] == 2 && marker[1] == 0 && release_child(pid, writer);
}

fn check_clone3() -> i32 {
    let mapping = page();
    if mapping < 0 { return 65; }
    let stack = mapping as u64;
    let ignore: u64[4] = [2, 0, 0, 0];
    if call(knix_abi::SYS_RT_SIGACTION, 10, address(bytes_of(ignore)), 0, 8) != 0 { return 66; }
    var child_tid: u32[1] = [0xffffffff; 1];
    var marker: u32[1] = [0; 1];
    let flags = CLONE_VM | CLONE_VFORK | CLONE_CLEAR_SIGHAND | CHILD_SETTID | CHILD_CLEARTID;
    let args: u64[11] = [flags, 0, address(bytes_of(child_tid)), 0, 17, stack, PAGE_SIZE, 0, 0, 0, 0];
    let pid = knix_fixture_vfork_clone3(address(bytes_of(args)), 88, address(bytes_of(marker)), stack + PAGE_SIZE);
    if pid < 0 { return 67; }
    var status: u32[1] = [0; 1];
    if call(knix_abi::SYS_WAIT4, pid as u64, address(bytes_of(status))) != pid { return 68; }
    if status[0] != 9 * 256 { return (status[0] >> 8) as i32; }
    if marker[0] != 3 || child_tid[0] != 0 { return 69; }
    var action: u64[4] = [0; 4];
    if call(knix_abi::SYS_RT_SIGACTION, 10, 0, address(bytes_of(action)), 8) != 0 || action[0] != 2 { return 70; }
    return if call(knix_abi::SYS_MUNMAP, stack, PAGE_SIZE) == 0 { 0 } else { 71 };
}

fn check_posix_spawn() -> i32 {
    let target = "/target\0";
    let missing = "/missing\0";
    let argv: u64[3] = [address(target), address("child\0"), 0];
    let env: u64[1] = [0];
    var pid: i32 = 0;
    let failure = posix_spawn(pid, missing[0], 0, 0, argv, env);
    if failure != 2 { return 100 + failure; }
    let writer = input_pipe();
    if writer < 0 { return 75; }
    let result = posix_spawn(pid, target[0], 0, 0, argv, env);
    if result != 0 { return 100 + result; }
    return if release_child(pid, writer) { 0 } else { 76 };
}

fn check_peer() -> i32 {
    var ready: u32[2] = [0; 2];
    var release: u32[2] = [0; 2];
    if call(knix_abi::SYS_PIPE, address(bytes_of(ready))) != 0 ||
       call(knix_abi::SYS_PIPE, address(bytes_of(release))) != 0 { return 81; }
    var state: u64[3] = [ready[0], release[1], 0];
    let argument = address(bytes_of(state));
    var worker: u64 = 0;
    if !knix_pthread::create(worker, argument) { return 82; }
    let pid = knix_fixture_vfork_peer(argument + 16, ready[1], release[0]);
    if (state[2] & 0xffffffff) != 3 || !exited(pid, 12) { return 83; }
    var result: u64 = 0;
    if knix_pthread::pthread_join(worker, result) != 0 || result != 31 { return 84; }
    return 0;
}

export fn knix_fixture_main(argc: i32) -> i32 {
    if argc > 1 {
        var byte: u8[1] = [0; 1];
        return if call(knix_abi::SYS_READ, 0, address(byte[..]), 1) == 1 && byte[..] == "r" { 11 } else { 79 };
    }
    var word: u32 = 0;
    if knix_fixture_locked_bits(word) != 1 || word != 0x400 { return 60; }
    if !check_exit() { return 61; }
    if !check_exec() { return 62; }
    let cloned = check_clone3();
    if cloned != 0 { return cloned; }
    let spawned = check_posix_spawn();
    if spawned != 0 { return spawned; }
    let peer = check_peer();
    if peer != 0 { return peer; }
    let message = "guest vfork shared memory and exec passed\n";
    return if call(knix_abi::SYS_WRITE, 1, address(message), message.len as u64) == message.len { 42 } else { 80 };
}
