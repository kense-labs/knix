import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_x86_64.syscall;

fn address(bytes: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(bytes); }

fn call(number: u64, first: u64 = 0, second: u64 = 0, third: u64 = 0, fourth: u64 = 0, fifth: u64 = 0) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(number as u32, first, second, third, fourth, fifth, 0);
}

fn child(parent: i64, file: u64, memory: u64, input: const u32[2]&, output: const u32[2]&) -> i32 {
    if call(knix_abi::SYS_GETPPID) != parent || call(knix_abi::SYS_GETPID) == parent ||
       call(knix_abi::SYS_GETTID) != call(knix_abi::SYS_GETPID) { return 61; }
    if call(knix_abi::SYS_CLOSE, input[1]) != 0 || call(knix_abi::SYS_CLOSE, output[0]) != 0 ||
       call(knix_abi::SYS_DUP2, output[1], 1) != 1 { return 62; }
    var byte: u8[1] = [0; 1];
    if call(knix_abi::SYS_READ, input[0], address(byte[..]), 1) != 1 || byte[..] != "x" { return 63; }
    if call(knix_abi::SYS_READ, file, memory, 1) != 1 || call(knix_abi::SYS_CLOSE, file) != 0 ||
       call(knix_abi::SYS_WRITE, 1, memory, 1) != 1 || call(knix_abi::SYS_MPROTECT, memory, 4096, 0) != 0 { return 64; }
    return 7;
}

fn check_signal_wait() -> bool {
    var tid: u32[1] = [0; 1];
    var status: u32[1] = [0xffffffff; 1];
    let pid = call(knix_abi::SYS_CLONE, 0x01200011, 0, 0, address(bytes_of(tid)));
    if pid == 0 {
        let current = call(knix_abi::SYS_GETPID);
        if tid[0] != (current as u32) { call(knix_abi::SYS_EXIT_GROUP, 65); }
        call(knix_abi::SYS_KILL, current as u64, 9);
        call(knix_abi::SYS_EXIT_GROUP, 66);
    }
    return pid > 0 && tid[0] == 0 && call(knix_abi::SYS_WAIT4, 0xffffffffffffffff, address(bytes_of(status))) == pid && status[0] == 9;
}

fn check_child_exec() -> bool {
    let pid = call(knix_abi::SYS_FORK);
    if pid == 0 {
        for fd in 3..8 { call(knix_abi::SYS_CLOSE, fd as u64); }
        let path = address("/target\0");
        let arguments: u64[3] = [path, address("x\0"), 0];
        call(knix_abi::SYS_EXECVE, path, address(bytes_of(arguments)));
        call(knix_abi::SYS_EXIT_GROUP, 67);
    }
    var status: u32[1] = [0xffffffff; 1];
    return pid > 0 && call(knix_abi::SYS_WAIT4, pid as u64, address(bytes_of(status))) == pid && status[0] == 42 * 256;
}

export fn knix_fixture_main() -> i32 {
    let file = call(knix_abi::SYS_OPEN, address("/input\0"), 0);
    let mapped = call(knix_abi::SYS_MMAP, 0, 4096, 3, 0x22, 0xffffffffffffffff);
    if file < 0 || mapped < 0 { return 70; }
    let file_fd = file as u64;
    let memory = mapped as u64;
    var input: u32[2] = [0; 2];
    var output: u32[2] = [0; 2];
    if call(knix_abi::SYS_READ, file_fd, memory, 1) != 1 ||
       call(knix_abi::SYS_PIPE, address(bytes_of(input))) != 0 ||
       call(knix_abi::SYS_PIPE, address(bytes_of(output))) != 0 { return 71; }

    let parent = call(knix_abi::SYS_GETPID);
    let pid = call(knix_abi::SYS_FORK);
    if pid == 0 { return child(parent, file_fd, memory, input, output); }
    if pid < 0 || call(knix_abi::SYS_WAIT4, pid as u64, 0, 1) != 0 ||
       call(knix_abi::SYS_CLOSE, input[0]) != 0 || call(knix_abi::SYS_CLOSE, output[1]) != 0 { return 72; }
    var byte: u8[1] = [0; 1];
    if call(knix_abi::SYS_WRITE, input[1], address("x"), 1) != 1 ||
       call(knix_abi::SYS_READ, output[0], address(byte[..]), 1) != 1 || byte[..] != "b" ||
       call(knix_abi::SYS_READ, output[0], address(byte[..]), 1) != 0 { return 73; }

    var status: u32[1] = [0xffffffff; 1];
    let status_address = address(bytes_of(status));
    if call(knix_abi::SYS_WAIT4, pid as u64, status_address) != pid || status[0] != 0x700 ||
       call(knix_abi::SYS_WAIT4, pid as u64, status_address) != knix_abi::ERR_CHILD { return 74; }
    if call(knix_abi::SYS_READ, file_fd, address(byte[..]), 1) != 1 || byte[..] != "c" ||
       call(knix_abi::SYS_WRITE, input[1], memory, 0) != 0 { return 75; }
    if !check_signal_wait() || !check_child_exec() { return 76; }
    if call(knix_abi::SYS_WRITE, 1, memory, 1) != 1 { return 77; }
    let message = " guest process and pipe contracts passed\n";
    if call(knix_abi::SYS_WRITE, 1, address(message), message.len as u64) != message.len { return 78; }
    return 42;
}
