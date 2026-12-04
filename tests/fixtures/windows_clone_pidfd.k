import knix_core from "../../src";
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_x86_64.process;
import knix_core.shim.linux_x86_64.syscall;

namespace abi = knix_process_abi;

let STACK_SIZE: u64 = 65536;
let PARENT_SETTID: u64 = 0x100000;
let DETACHED: u64 = 0x400000;
let THREAD_FLAGS: u64 = 0x50f00 | abi::CLONE_PIDFD;

extern fn knix_clone_pidfd_thread(flags: u64, stack: u64, output: u64) -> i64;
extern fn knix_clone3_pidfd_thread(arguments: u64, size: u64) -> i64;

fn address(data: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(data); }

fn call(op: u64, a: u64 = 0, b: u64 = 0, c: u64 = 0, d: u64 = 0, e: u64 = 0, f: u64 = 0) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(op as u32, a, b, c, d, e, f);
}

fn rollback() -> i32 {
    var fd: u32[1] = [0xffffffff];
    let output = address(bytes_of(fd));
    let flags = abi::CLONE_PIDFD | 17;
    if call(knix_abi::SYS_CLONE, flags, 0, 1) != knix_abi::ERR_FAULT ||
       call(knix_abi::SYS_CLONE, flags | PARENT_SETTID, 0, output) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_CLONE, flags | DETACHED, 0, output) != knix_abi::ERR_INVAL { return 201; }
    var saved: u64[2] = [0; 2];
    if call(knix_abi::SYS_PRLIMIT64, 0, 7, 0, address(bytes_of(saved))) != 0 { return 202; }
    let limited: u64[2] = [0, saved[1]];
    if call(knix_abi::SYS_PRLIMIT64, 0, 7, address(bytes_of(limited))) != 0 ||
       call(knix_abi::SYS_CLONE, flags, 0, output) != knix_abi::ERR_MFILE ||
       call(knix_abi::SYS_PRLIMIT64, 0, 7, address(bytes_of(saved))) != 0 { return 203; }
    return if fd[0] == 0xffffffff && call(knix_abi::SYS_WAITID, abi::P_ALL, 0, 0, abi::WEXITED | abi::WNOHANG) ==
              knix_abi::ERR_CHILD { 0 } else { 204 };
}

fn clone_process(extended: bool, expected_fd: u64) -> i32 {
    var fd: u32[1] = [0xffffffff];
    var parent_tid: u32[1] = [0];
    let output = address(bytes_of(fd));
    let flags = abi::CLONE_PIDFD;
    var args: u64[11] = [flags | PARENT_SETTID, output, 0, output, 17, 0, 0, 0, 0, 0, 0];
    let arguments = address(bytes_of(args));
    if extended && call(knix_abi::SYS_CLONE3, arguments, 88) != knix_abi::ERR_INVAL { return 205; }
    args[3] = address(bytes_of(parent_tid));
    let pid = if extended { call(knix_abi::SYS_CLONE3, arguments, 88) }
              else { call(knix_abi::SYS_CLONE, flags | 17, 0, output) };
    if pid == 0 {
        let absent = call(knix_abi::SYS_FCNTL, expected_fd, 1) == knix_abi::ERR_BADF;
        call(knix_abi::SYS_EXIT_GROUP, if absent && fd[0] == 0xffffffff && parent_tid[0] == 0 { 62 } else { 1 });
        return 206;
    }
    if pid < 0 || (extended && parent_tid[0] != pid) || (!extended && parent_tid[0] != 0) { return 207; }
    let descriptor = fd[0] as u64;
    if descriptor != expected_fd || call(knix_abi::SYS_FCNTL, descriptor, 1) != 1 ||
       call(knix_abi::SYS_FCNTL, descriptor, 3) != 2 { return 208; }
    var info: u32[32] = [0; 32];
    if call(knix_abi::SYS_WAITID, abi::P_PIDFD, descriptor, address(bytes_of(info)), abi::WEXITED) != 0 ||
       info[0] != 17 || info[2] != abi::CLD_EXITED || info[4] != pid || info[6] != 62 { return 209; }
    return if call(knix_abi::SYS_CLOSE, descriptor) == 0 { 0 } else { 210 };
}

fn clone_thread(extended: bool, stack: u64, expected_fd: u64) -> i32 {
    var fd: u32[1] = [0xffffffff];
    let output = address(bytes_of(fd));
    let args: u64[11] = [THREAD_FLAGS, output, 0, 0, 0, stack, STACK_SIZE, 0, 0, 0, 0];
    let tid = if extended { knix_clone3_pidfd_thread(address(bytes_of(args)), 88) }
              else { knix_clone_pidfd_thread(THREAD_FLAGS, stack + STACK_SIZE, output) };
    if tid <= 0 || fd[0] != expected_fd { return 211; }
    let descriptor = fd[0] as u64;
    if call(knix_abi::SYS_FCNTL, descriptor, 1) != 1 || call(knix_abi::SYS_FCNTL, descriptor, 3) != 0x82 ||
       call(knix_abi::SYS_WAITID, abi::P_PIDFD, descriptor, 0, abi::WEXITED | abi::WNOHANG) != knix_abi::ERR_CHILD { return 212; }
    var poll: u32[2] = [fd[0], 0x41];
    if call(knix_abi::SYS_POLL, address(bytes_of(poll)), 1, 1000) != 1 || (poll[1] >> 16) != 0x51 ||
       call(knix_abi::SYS_PIDFD_SEND_SIGNAL, descriptor, 0) != knix_abi::ERR_SRCH { return 213; }
    return if call(knix_abi::SYS_CLOSE, descriptor) == 0 { 0 } else { 214 };
}

export fn knix_fixture_main() -> i32 {
    let errors = rollback();
    if errors != 0 { return errors; }
    let expected = call(knix_abi::SYS_PIDFD_OPEN, call(knix_abi::SYS_GETPID) as u64);
    if expected < 0 || call(knix_abi::SYS_CLOSE, expected as u64) != 0 { return 215; }
    let stack = call(knix_abi::SYS_MMAP, 0, STACK_SIZE, 3, 0x22, 0xffffffffffffffff);
    if stack < 0 { return 216; }
    for extended in [false, true] {
        let process = clone_process(extended, expected as u64);
        if process != 0 { return process; }
        let thread = clone_thread(extended, stack as u64, expected as u64);
        if thread != 0 { return thread; }
    }
    return if call(knix_abi::SYS_MUNMAP, stack as u64, STACK_SIZE) == 0 { 0 } else { 217 };
}
