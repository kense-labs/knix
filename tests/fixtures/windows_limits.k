import knix_core from "../../src";
import knix_core.domain.execution.address_space;
import knix_core.platform.linux_kernel;
import knix_core.shim.linux_resource_limits;
import knix_core.shim.linux_x86_64.syscall;

let FILE = "/work/limits.bin\0";
let SIGNAL_FILE = "/work/limit-signal.bin\0";
let PROGRAM = "/tools/limits\0";
let FSIZE: u64 = 1;
let STACK: u64 = 3;
let CORE: u64 = 4;
let NOFILE: u64 = 7;
let INF: u64 = 0xffffffffffffffff;

extern fn knix_fixture_copy_memory(target: u64, source: u64, length: u64);

fn address(bytes: const u8[:]) -> u64 { return knix_linux_kernel::buffer_address(bytes); }

fn call(number: u64, a: u64 = 0, b: u64 = 0, c: u64 = 0, d: u64 = 0, e: u64 = 0) -> i64 {
    return knix_linux_kernel::knix_linux_syscall(number as u32, a, b, c, d, e, 0);
}

fn get(resource: u64, soft: u64, hard: u64, pid: u64 = 0) -> bool {
    var output: u64[2] = [0; 2];
    let result = if pid == 0 { call(knix_abi::SYS_GETRLIMIT, resource, address(bytes_of(output))) }
                 else { call(knix_abi::SYS_PRLIMIT64, pid, resource, 0, address(bytes_of(output))) };
    return result == 0 && output[0] == soft && output[1] == hard;
}

fn set(resource: u64, soft: u64, hard: u64) -> i64 {
    let value: u64[2] = [soft, hard];
    return call(knix_abi::SYS_SETRLIMIT, resource, address(bytes_of(value)));
}

fn open(path: const u8[:]) -> i64 {
    return call(knix_abi::SYS_OPENAT, 0xffffff9c, address(path), 0xc2, 0x180);
}

fn process_checks() -> i32 {
    if !get(NOFILE, 64, 64) || !get(STACK, knix_execution::STACK_SIZE, knix_execution::STACK_SIZE) ||
       !get(FSIZE, INF, INF) || !get(CORE, 0, 0) { return 138; }
    let pid = call(knix_abi::SYS_GETPID) as u64;
    let high = call(knix_abi::SYS_DUP2, 1, 12);
    let value: u64[2] = [5, 8];
    var old: u64[2] = [0; 2];
    if high != 12 || call(knix_abi::SYS_DUP2, 1, 0) != 0 ||
       call(knix_abi::SYS_PRLIMIT64, pid, NOFILE, address(bytes_of(value)), address(bytes_of(old))) != 0 ||
       old[0] != 64 || old[1] != 64 || set(NOFILE, 9, 8) != knix_abi::ERR_INVAL ||
       set(NOFILE, 5, 9) != knix_abi::ERR_PERM { return 139; }
    let lower: u64[2] = [4, 8];
    if call(knix_abi::SYS_PRLIMIT64, 0, NOFILE, address(bytes_of(lower)), 1) != knix_abi::ERR_FAULT ||
       !get(NOFILE, 4, 8) || call(knix_abi::SYS_GETRLIMIT, NOFILE, 0) != knix_abi::ERR_FAULT ||
       call(knix_abi::SYS_SETRLIMIT, NOFILE, 0) != knix_abi::ERR_FAULT ||
       call(knix_abi::SYS_PRLIMIT64, 0x7654, NOFILE) != knix_abi::ERR_SRCH ||
       call(knix_abi::SYS_PRLIMIT64, 0, 0x7654) != knix_abi::ERR_INVAL { return 140; }
    if call(knix_abi::SYS_DUP2, 12, 12) != 12 || call(knix_abi::SYS_DUP2, 1, 9) != knix_abi::ERR_BADF ||
       call(knix_abi::SYS_FCNTL, 12, 1) != 0 || call(knix_abi::SYS_FCNTL, 1, 0, 4) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_FCNTL, 1, 0, 3) != 3 || call(knix_abi::SYS_FCNTL, 1, 0, 3) != knix_abi::ERR_MFILE {
        return 141;
    }
    let child = call(knix_abi::SYS_FORK);
    if child == 0 {
        if !get(NOFILE, 4, 8) { return 142; }
        call(knix_abi::SYS_KILL, call(knix_abi::SYS_GETPID) as u64, 19);
        if !get(NOFILE, 2, 2) || call(knix_abi::SYS_DUP, 1) != knix_abi::ERR_MFILE ||
           call(knix_abi::SYS_FCNTL, 12, 1) != 0 { return 143; }
        return 0;
    }
    var status: u32[1] = [0];
    let stopped = address(bytes_of(status));
    let child_limit: u64[2] = [2, 2];
    if child < 0 || call(knix_abi::SYS_WAIT4, child as u64, stopped, 2) != child || status[0] != 0x137f ||
       !get(NOFILE, 4, 8, child as u64) ||
       call(knix_abi::SYS_PRLIMIT64, child as u64, NOFILE, address(bytes_of(child_limit))) != 0 ||
       call(knix_abi::SYS_KILL, child as u64, 18) != 0 ||
       call(knix_abi::SYS_WAIT4, child as u64, stopped) != child || status[0] != 0 ||
       !get(NOFILE, 4, 8) || call(knix_abi::SYS_CLOSE, 3) != 0 || call(knix_abi::SYS_FCNTL, 1, 0, 3) != 3 {
        return 144;
    }
    return 0;
}

fn file_checks() -> i32 {
    let opened = open(FILE);
    if opened < 0 { return 145; }
    let fd = opened as u64;
    defer call(knix_abi::SYS_UNLINK, address(FILE));
    defer call(knix_abi::SYS_CLOSE, fd);
    let ignore: u64[4] = [1, 0, 0, 0];
    if call(knix_abi::SYS_WRITE, fd, address("abcdefghij"), 10) != 10 || set(FSIZE, 6, 10) != 0 ||
       call(knix_abi::SYS_RT_SIGACTION, knix_limit_abi::SIGXFSZ, address(bytes_of(ignore)), 0, 8) != 0 {
        return 146;
    }
    let mapping = call(knix_abi::SYS_MMAP, 0, 4096, 3, 1, fd);
    if mapping < 0 { return 157; }
    knix_fixture_copy_memory(mapping as u64, address("XY"), 2);
    var resized: u8[9] = [0; 9];
    if call(knix_abi::SYS_FTRUNCATE, fd, 8) != 0 ||
       call(knix_abi::SYS_MUNMAP, mapping as u64, 4096) != 0 ||
       call(knix_abi::SYS_PREAD64, fd, address(resized[..]), 9) != 8 || resized[..8] != "XYcdefgh" ||
       call(knix_abi::SYS_FTRUNCATE, fd, 9) != knix_abi::ERR_FBIG ||
       call(knix_abi::SYS_TRUNCATE, address(FILE), 7) != 0 ||
       call(knix_abi::SYS_TRUNCATE, address(FILE), 8) != knix_abi::ERR_FBIG ||
       call(knix_abi::SYS_TRUNCATE, address(FILE), 0) != 0 ||
       call(knix_abi::SYS_FTRUNCATE, fd, INF) != knix_abi::ERR_INVAL ||
       call(knix_abi::SYS_LSEEK, fd) != 0 { return 147; }
    let vector: u64[4] = [address("abcd"), 4, address("efgh"), 4];
    if call(knix_abi::SYS_WRITEV, fd, address(bytes_of(vector)), 2) != 6 ||
       call(knix_abi::SYS_LSEEK, fd, 0, 1) != 6 ||
       call(knix_abi::SYS_PWRITE64, fd, address("xyz"), 3, 5) != 1 ||
       call(knix_abi::SYS_PWRITE64, fd, address("xyz"), 3, 6) != knix_abi::ERR_FBIG ||
       call(knix_abi::SYS_PWRITE64, fd, address("xyz"), 0, 6) != 0 { return 148; }
    if call(knix_abi::SYS_FCNTL, fd, 4, 0x400) != 0 ||
       call(knix_abi::SYS_FTRUNCATE, fd, 5) != 0 ||
       call(knix_abi::SYS_WRITE, fd, address("XYZ"), 3) != 1 ||
       call(knix_abi::SYS_PWRITE64, fd, address("XYZ"), 3, 0) != knix_abi::ERR_FBIG { return 149; }
    var bytes: u8[7] = [0; 7];
    if call(knix_abi::SYS_PREAD64, fd, address(bytes[..]), 7) != 6 || bytes[..6] != "abcdeX" { return 150; }
    return 0;
}

fn stack_exec() -> i32 {
    let path = address(PROGRAM);
    let argv: u64[5] = [path, address("after\0"), address("stack\0"), address("exec\0"), 0];
    let beyond = knix_execution::STACK_TOP - 65536 - 4096;
    if set(STACK, 65536, knix_execution::STACK_SIZE) != 0 ||
       call(knix_abi::SYS_GETRLIMIT, STACK, beyond) != 0 { return 151; }
    call(knix_abi::SYS_EXECVE, path, address(bytes_of(argv)), 0);
    return 152;
}

fn stack_replaced() -> i32 {
    let beyond = knix_execution::STACK_TOP - 65536 - 4096;
    if !get(STACK, 65536, knix_execution::STACK_SIZE) ||
       call(knix_abi::SYS_GETRLIMIT, STACK, beyond) != knix_abi::ERR_FAULT ||
       call(knix_abi::SYS_GETRLIMIT, STACK, knix_execution::STACK_TOP - 65536) != 0 { return 154; }
    return 0;
}

fn file_limit_signal() -> i32 {
    let fd = open(SIGNAL_FILE);
    if fd < 0 || set(FSIZE, 1, 1) != 0 { return 155; }
    call(knix_abi::SYS_PWRITE64, fd as u64, address("x"), 1, 1);
    return 156;
}

export fn knix_fixture_main(argc: i32) -> i32 {
    if argc == 1 { return process_checks(); }
    if argc == 2 { return file_checks(); }
    if argc == 3 { return stack_exec(); }
    if argc == 4 { return stack_replaced(); }
    return file_limit_signal();
}
